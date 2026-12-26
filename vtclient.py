#!/usr/bin/env python3
"""Minimal VirusTotal API v3 client - standard library only.

Free public tier limits: 4 requests/minute, 500/day, 32 MB uploads.
Everything here is built around those limits: a cross-process locked sliding
window, an atomically-written response cache, and hash-lookup-before-upload.

No third-party dependencies. Python 3.8+.
"""

from __future__ import annotations

import base64
import contextlib
import email.utils
import hashlib
import ipaddress
import json
import os
import pathlib
import re
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

API = "https://www.virustotal.com/api/v3"
UA = "vt-check/1.1 (stdlib)"
FREE_UPLOAD_LIMIT = 32 * 1024 * 1024
PREMIUM_UPLOAD_LIMIT = 650 * 1024 * 1024

# Retry policy. Only these are retried; 4xx (except 429) are permanent.
RETRY_STATUSES = {408, 425, 429, 500, 502, 503, 504}
MAX_RETRY_SLEEP = 60.0
DEFAULT_RETRY_AFTER = 15.0

_HASH_RE = re.compile(r"^[0-9a-fA-F]{32,128}$")
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
    r"[a-zA-Z]{2,63}$"
)


class VTError(Exception):
    """Any non-recoverable failure talking to VirusTotal."""


class AuthError(VTError):
    """Missing or rejected API key."""


class NotFound(VTError):
    """VirusTotal has no record of this object."""


class RateLimited(VTError):
    """Quota exhausted; carries the server's suggested delay."""

    def __init__(self, message, retry_after=DEFAULT_RETRY_AFTER):
        super().__init__(message)
        self.retry_after = retry_after


# --------------------------------------------------------------------------
# validation
# --------------------------------------------------------------------------


def validate_hash(value) -> str:
    if not isinstance(value, str) or not _HASH_RE.match(value):
        raise VTError(f"invalid file hash: {value!r}")
    return value.lower()


def validate_domain(value) -> str:
    """Validate and canonicalise a domain name.

    Non-ASCII names are converted to their IDNA (punycode) form, which is the
    canonical representation VirusTotal expects - this is a re-encoding of the
    same name, not a change of identity. Anything that could alter the request
    path is rejected.
    """
    if not isinstance(value, str):
        raise VTError(f"invalid domain: {value!r}")
    value = value.strip().rstrip(".")
    if "/" in value or "\\" in value or "?" in value or "#" in value:
        raise VTError(f"invalid domain: {value!r}")
    if "@" in value or ":" in value:
        raise VTError(f"invalid domain: {value!r}")
    if not value.isascii():
        try:
            value = value.encode("idna").decode("ascii")
        except (UnicodeError, ValueError):
            raise VTError(f"invalid domain: {value!r}") from None
    if len(value) > 253 or not _DOMAIN_RE.match(value):
        raise VTError(f"invalid domain: {value!r}")
    return value.lower()


def validate_ip(value) -> str:
    if not isinstance(value, str):
        raise VTError(f"invalid IP: {value!r}")
    text = value.strip()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        raise VTError(f"invalid IP: {value!r}") from None


def validate_url(value) -> str:
    if not isinstance(value, str) or not value:
        raise VTError("invalid URL: empty")
    text = value.strip()
    if any(ord(ch) < 0x20 for ch in text):
        raise VTError("invalid URL: control characters")
    try:
        parts = urllib.parse.urlsplit(text)
    except ValueError as exc:
        raise VTError(f"invalid URL: {exc}") from None
    if parts.scheme.lower() not in ("http", "https"):
        raise VTError(f"invalid URL scheme: {parts.scheme!r}")
    if not parts.hostname:
        raise VTError("invalid URL: no host")
    try:
        parts.port
    except ValueError:
        raise VTError("invalid URL: bad port") from None
    return text


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------


def url_id(url: str) -> str:
    """VirusTotal's URL identifier: urlsafe base64 of the URL, padding stripped."""
    return base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")


def sha256_file(path, chunk=1024 * 1024) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            block = fh.read(chunk)
            if not block:
                break
            h.update(block)
    return h.hexdigest()


def cache_key(method: str, url: str, body=None) -> str:
    h = hashlib.sha256()
    h.update(method.encode())
    h.update(b"\0")
    h.update(url.encode())
    if body:
        h.update(b"\0")
        h.update(hashlib.sha256(body).digest())
    return h.hexdigest()


def _quote_filename(name):
    """Make a filename safe for a multipart Content-Disposition header.

    Strips CR/LF (header injection), quotes and backslashes, and any control
    characters. Falls back to a fixed name when nothing usable remains.
    """
    base = os.path.basename(str(name)).replace("\r", "").replace("\n", "")
    base = re.sub(r'["\\\x00-\x1f\x7f]', "_", base).strip()
    return base or "upload.bin"


def _multipart(fields, files, boundary=None):
    """Build a multipart/form-data body. files: {name: (filename, bytes)}."""
    boundary = boundary or "----vtcheck" + uuid.uuid4().hex
    out = bytearray()
    for name, value in fields.items():
        safe_name = _quote_filename(name)
        out += (
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="{safe_name}"\r\n\r\n'
            f"{value}\r\n"
        ).encode("utf-8")
    for name, (filename, data) in files.items():
        safe_name = _quote_filename(name)
        safe_file = _quote_filename(filename)
        out += (
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="{safe_name}"; '
            f'filename="{safe_file}"\r\n'
            f"Content-Type: application/octet-stream\r\n\r\n"
        ).encode("utf-8")
        out += data
        out += b"\r\n"
    out += f"--{boundary}--\r\n".encode("utf-8")
    return bytes(out), f"multipart/form-data; boundary={boundary}"


def _multipart_from_file(field, filename, path, boundary=None):
    """Build a single-file multipart body without copying the file three times.

    The transport takes a complete `bytes` body, so the whole request has to be
    in memory; true streaming would mean changing that contract. What this does
    avoid is `read_bytes()` plus two extra full-size copies: the body is
    allocated once at its exact final size and the file is read into it in
    chunks. Peak use is therefore about one file size, not three.

    The premium limit is 650 MB, so a premium upload still costs ~650 MB of RAM.
    """
    boundary = boundary or "----vtcheck" + uuid.uuid4().hex
    head = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="{_quote_filename(field)}"; '
        f'filename="{_quote_filename(filename)}"\r\n'
        f"Content-Type: application/octet-stream\r\n\r\n"
    ).encode("utf-8")
    tail = f"\r\n--{boundary}--\r\n".encode("utf-8")

    size = path.stat().st_size
    body = bytearray(len(head) + size + len(tail))
    body[: len(head)] = head
    view = memoryview(body)[len(head): len(head) + size]
    filled = 0
    try:
        with open(path, "rb") as fh:
            while filled < size:
                chunk = fh.read(min(1024 * 1024, size - filled))
                if not chunk:
                    break
                view[filled: filled + len(chunk)] = chunk
                filled += len(chunk)
    except OSError as exc:
        raise VTError(f"cannot read {path}: {exc}") from None
    if filled != size:
        raise VTError(f"{path.name} changed size while being uploaded")
    body[len(head) + size:] = tail
    return body, f"multipart/form-data; boundary={boundary}"


# --------------------------------------------------------------------------
# cross-process locking
# --------------------------------------------------------------------------


@contextlib.contextmanager
def _file_lock(path):
    """Exclusive advisory lock on `path`.

    Uses fcntl on POSIX and msvcrt on Windows. Both are released automatically
    if the process dies, so a crash cannot leave a stale lock behind.
    """
    path = pathlib.Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fh = open(path, "a+b")
    try:
        if os.name == "nt":  # pragma: no cover - platform specific
            import msvcrt

            fh.seek(0)
            while True:
                try:
                    msvcrt.locking(fh.fileno(), msvcrt.LK_LOCK, 1)
                    break
                except OSError:
                    time.sleep(0.05)
            try:
                yield
            finally:
                fh.seek(0)
                with contextlib.suppress(OSError):
                    msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                with contextlib.suppress(OSError):
                    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
    finally:
        fh.close()


def _atomic_write(path, data: bytes):
    """Write `data` to `path` atomically via a unique temp file in the same dir."""
    path = pathlib.Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".tmp-", suffix=".part")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


# --------------------------------------------------------------------------
# rate limiting
# --------------------------------------------------------------------------


class RateLimiter:
    """Sliding-window limiter persisted across processes.

    Every read-modify-write of the state file happens under an exclusive
    cross-process lock, so N concurrent CLI runs share one budget instead of
    each thinking it has the full 4/minute.
    """

    def __init__(self, path, per_minute: int = 4, window: float = 60.0):
        self.path = pathlib.Path(path)
        self.lock_path = self.path.with_suffix(self.path.suffix + ".lock")
        self.per_minute = per_minute
        self.window = window

    def _load(self):
        """Read timestamps; a corrupted file is treated as empty state."""
        try:
            raw = self.path.read_text(encoding="utf-8")
        except OSError:
            return []
        try:
            data = json.loads(raw)
        except ValueError:
            return []
        if not isinstance(data, list):
            return []
        stamps = []
        for item in data:
            if isinstance(item, (int, float)) and not isinstance(item, bool):
                stamps.append(float(item))
        return stamps

    def _save(self, stamps):
        payload = json.dumps(sorted(stamps)[-256:]).encode("utf-8")
        _atomic_write(self.path, payload)

    def acquire(self, wait: bool = True):
        if self.per_minute <= 0:
            return 0.0
        slept = 0.0
        while True:
            with _file_lock(self.lock_path):
                now = time.time()
                stamps = [t for t in self._load() if now - t < self.window]
                # Drop absurd timestamps (clock skew / corruption) so they can
                # never wedge the limiter forever.
                stamps = [t for t in stamps if t <= now + 1.0]
                if len(stamps) < self.per_minute:
                    stamps.append(now)
                    self._save(stamps)
                    return slept
                delay = self.window - (now - min(stamps)) + 0.05
            if not wait:
                raise VTError(f"rate limit hit, retry in {delay:.1f}s")
            time.sleep(max(0.0, delay))
            slept += max(0.0, delay)


# --------------------------------------------------------------------------
# cache
# --------------------------------------------------------------------------


class Cache:
    """Tiny JSON cache. Verdicts change, so entries expire.

    TTL semantics: a positive value is a lifetime in seconds, and `0` disables
    expiry entirely (entries live until removed). Negative values are treated
    as 0 rather than as "everything is already stale", which would silently
    turn the cache off.
    """

    def __init__(self, root, ttl: float = 7 * 86400):
        self.root = pathlib.Path(root)
        try:
            self.ttl = max(0.0, float(ttl))
        except (TypeError, ValueError):
            self.ttl = 0.0

    def _path(self, key):
        # Keys are hex digests we generate, but never trust that at a boundary:
        # reject anything that could escape the cache directory.
        if not isinstance(key, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", key):
            raise VTError(f"invalid cache key: {key!r}")
        return self.root / key[:2] / (key + ".json")

    def get(self, key):
        try:
            path = self._path(key)
            raw = path.read_text(encoding="utf-8")
        except (OSError, VTError):
            return None
        try:
            data = json.loads(raw)
        except ValueError:
            # Half-written or corrupted entry: treat as a miss.
            return None
        if not isinstance(data, dict):
            return None
        ts = data.get("_ts")
        if not isinstance(ts, (int, float)) or isinstance(ts, bool):
            return None
        if self.ttl and time.time() - ts > self.ttl:
            return None
        return data.get("value")

    def put(self, key, value):
        try:
            path = self._path(key)
            payload = json.dumps({"_ts": time.time(), "value": value}).encode("utf-8")
            _atomic_write(path, payload)
        except (OSError, VTError, TypeError, ValueError):
            # A cache failure must never fail a lookup.
            pass


# --------------------------------------------------------------------------
# transport
# --------------------------------------------------------------------------


def urllib_transport(method, url, headers, body, timeout):
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers or {}), exc.read()
    except urllib.error.URLError as exc:
        raise VTError(f"network error: {exc.reason}") from exc
    except (TimeoutError, OSError) as exc:
        raise VTError(f"network error: {exc}") from exc


def parse_retry_after(value, default=DEFAULT_RETRY_AFTER):
    """Retry-After is either delta-seconds or an HTTP-date. Both are accepted."""
    if value is None:
        return default
    text = str(value).strip()
    if not text:
        return default
    try:
        seconds = float(text)
    except ValueError:
        pass
    else:
        if seconds < 0:
            return default
        return min(seconds, MAX_RETRY_SLEEP)
    try:
        when = email.utils.parsedate_to_datetime(text)
    except (TypeError, ValueError):
        return default
    if when is None:
        return default
    if when.tzinfo is None:
        import datetime as _dt

        when = when.replace(tzinfo=_dt.timezone.utc)
    delta = when.timestamp() - time.time()
    if delta <= 0:
        return 0.0
    return min(delta, MAX_RETRY_SLEEP)


def _header(headers, name, default=None):
    if not headers:
        return default
    for key, value in headers.items():
        if key.lower() == name.lower():
            return value
    return default


# --------------------------------------------------------------------------
# client
# --------------------------------------------------------------------------


class VT:
    def __init__(
        self,
        api_key: str,
        cache_dir=None,
        per_minute: int = 4,
        ttl: float = 7 * 86400,
        timeout: float = 60.0,
        retries: int = 3,
        transport=None,
        sleep=time.sleep,
    ):
        if not api_key or not str(api_key).strip():
            raise AuthError(
                "no API key. Set VT_API_KEY, or pass --key, or write the key to "
                "~/.config/vt-check/api_key"
            )
        self._api_key = str(api_key).strip()
        root = pathlib.Path(cache_dir or default_cache_dir())
        self.cache = Cache(root, ttl=ttl)
        self.limiter = RateLimiter(root / "ratelimit.json", per_minute=per_minute)
        self.timeout = timeout
        self.retries = max(0, int(retries))
        self.transport = transport or urllib_transport
        self._sleep = sleep
        self.requests_made = 0

    def __repr__(self):  # never leak the key
        return f"VT(cache_dir={self.cache.root!s}, per_minute={self.limiter.per_minute})"

    def __str__(self):
        return self.__repr__()

    @property
    def api_key(self):
        return self._api_key

    # -- core ------------------------------------------------------------

    def _request(
        self,
        method,
        path,
        params=None,
        body=None,
        content_type=None,
        cache=True,
        refresh=False,
    ):
        url = API + path
        if params:
            url += "?" + urllib.parse.urlencode(params)

        # Only GETs are cached, so hashing a large POST body to build a key that
        # will never be used would cost a full pass over the upload.
        key = cache_key(method, url, body if method == "GET" else None)
        if cache and not refresh:
            hit = self.cache.get(key)
            if hit is not None:
                return hit

        headers = {
            "x-apikey": self._api_key,
            "accept": "application/json",
            "user-agent": UA,
        }
        if content_type:
            headers["content-type"] = content_type

        last_error = None
        for attempt in range(self.retries + 1):
            self.limiter.acquire()
            self.requests_made += 1
            try:
                status, resp_headers, raw = self.transport(
                    method, url, headers, body, self.timeout
                )
            except VTError as exc:
                # Transport-level network failure: retryable.
                last_error = exc
                if attempt < self.retries:
                    self._sleep(self._backoff(attempt))
                    continue
                raise

            if status == 200:
                try:
                    data = json.loads(raw.decode("utf-8"))
                except (ValueError, UnicodeDecodeError) as exc:
                    raise VTError(f"bad JSON from {path}: {exc}") from None
                if cache and method == "GET":
                    self.cache.put(key, data)
                return data

            if status in (401, 403):
                raise AuthError(
                    "API key rejected (401/403). Check VT_API_KEY - the free key "
                    "must be from virustotal.com/gui/my-apikey"
                )
            if status == 404:
                raise NotFound(f"not found: {path}")
            if status == 429:
                delay = parse_retry_after(_header(resp_headers, "retry-after"))
                last_error = RateLimited("quota exceeded (429)", retry_after=delay)
                if attempt < self.retries:
                    self._sleep(delay)
                    continue
                raise last_error
            if status in RETRY_STATUSES:
                last_error = VTError(f"server error {status}")
                if attempt < self.retries:
                    server_delay = _header(resp_headers, "retry-after")
                    delay = (
                        parse_retry_after(server_delay)
                        if server_delay is not None
                        else self._backoff(attempt)
                    )
                    self._sleep(delay)
                    continue
                raise last_error

            snippet = raw[:200].decode("utf-8", "replace")
            raise VTError(f"HTTP {status} for {path}: {snippet}")

        raise last_error or VTError("request failed")

    @staticmethod
    def _backoff(attempt):
        return min(MAX_RETRY_SLEEP, 2.0 ** attempt)

    # -- endpoints -------------------------------------------------------

    def file_report(self, file_hash, refresh=False):
        return self._request("GET", f"/files/{validate_hash(file_hash)}", refresh=refresh)

    def url_report(self, url, refresh=False):
        return self._request(
            "GET", f"/urls/{url_id(validate_url(url))}", refresh=refresh
        )

    def domain_report(self, domain, refresh=False):
        return self._request(
            "GET", f"/domains/{urllib.parse.quote(validate_domain(domain))}", refresh=refresh
        )

    def ip_report(self, ip, refresh=False):
        # IPv6 colons are valid path characters; only encode what is unsafe.
        safe = urllib.parse.quote(validate_ip(ip), safe=":")
        return self._request("GET", f"/ip_addresses/{safe}", refresh=refresh)

    def analysis(self, analysis_id):
        # polling - never cache, the status changes
        if not isinstance(analysis_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", analysis_id):
            raise VTError(f"invalid analysis id: {analysis_id!r}")
        return self._request("GET", f"/analyses/{analysis_id}", cache=False)

    def upload_file(self, path, premium=False):
        path = pathlib.Path(path)
        try:
            size = path.stat().st_size
        except OSError as exc:
            raise VTError(f"cannot read {path}: {exc}") from None
        if not path.is_file():
            raise VTError(f"not a regular file: {path}")
        limit = PREMIUM_UPLOAD_LIMIT if premium else FREE_UPLOAD_LIMIT
        if size > limit:
            raise VTError(
                f"{path.name} is {size} bytes, over the "
                f"{limit // (1024 * 1024)} MB limit"
            )
        if size == 0:
            raise VTError(f"{path.name} is empty, nothing to upload")
        payload, ctype = _multipart_from_file("file", path.name, path)
        return self._request("POST", "/files", body=payload, content_type=ctype)

    def scan_url(self, url):
        payload = urllib.parse.urlencode({"url": validate_url(url)}).encode()
        return self._request(
            "POST",
            "/urls",
            body=payload,
            content_type="application/x-www-form-urlencoded",
        )

    def wait_analysis(self, analysis_id, timeout=180.0, interval=5.0):
        """Poll until the analysis completes, fails, or times out.

        A status outside {queued, in-progress, completed} means VirusTotal has
        given up on this analysis; polling further would just burn the rate
        limit until the deadline.
        """
        deadline = time.time() + timeout
        while time.time() < deadline:
            data = self.analysis(analysis_id)
            attrs = (data.get("data") or {}).get("attributes") if isinstance(data, dict) else None
            attrs = attrs if isinstance(attrs, dict) else {}
            status = attrs.get("status")
            if status == "completed":
                return data
            if status not in ("queued", "in-progress", None):
                raise VTError(f"analysis {analysis_id} ended with status {status!r}")
            self._sleep(interval)
        raise VTError(f"analysis {analysis_id} did not finish in {timeout:.0f}s")


def default_cache_dir() -> pathlib.Path:
    base = os.environ.get("XDG_CACHE_HOME") or os.path.expanduser("~/.cache")
    return pathlib.Path(base) / "vt-check"


PLACEHOLDERS = {
    "PASTE_YOUR_KEY_HERE",
    "YOUR_KEY",
    "YOUR_API_KEY",
    "changeme",
    "<your-key>",
    "your_key_here",
}


def _read_key_file(path):
    """Read the first usable line of a key file.

    The target must be a regular file (no devices, FIFOs or directories). A
    key file readable by group/other is a credential leak, so it is reported on
    stderr; the key is still used, because refusing it would break setups whose
    permissions the user cannot change (containers, shared CI mounts).
    """
    import stat as _stat

    try:
        st = os.stat(path)
    except OSError:
        return ""
    if not _stat.S_ISREG(st.st_mode):
        return ""
    if st.st_mode & (_stat.S_IRGRP | _stat.S_IROTH):
        import sys

        print(
            f"warning: {path} is readable by other users; run: chmod 600 {path}",
            file=sys.stderr,
        )
    try:
        text = pathlib.Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line in PLACEHOLDERS or line.lower() in PLACEHOLDERS:
            continue
        if not line.isprintable():
            continue
        if any(ch.isspace() for ch in line):
            continue
        return line
    return ""


def load_api_key(explicit=None) -> str:
    """--key > $VT_API_KEY > ~/.config/vt-check/api_key > ~/.vtkey.

    Explicit key wins, then the environment, then the files. Placeholders are
    ignored everywhere. A key file readable by other users produces a warning
    but is still used; see `_read_key_file`.
    """
    if explicit and explicit.strip():
        return explicit.strip()
    env = os.environ.get("VT_API_KEY", "").strip()
    if env and env not in PLACEHOLDERS and env.lower() not in PLACEHOLDERS:
        return env
    for candidate in (
        pathlib.Path(os.path.expanduser("~/.config/vt-check/api_key")),
        pathlib.Path(os.path.expanduser("~/.vtkey")),
    ):
        key = _read_key_file(candidate)
        if key:
            return key
    return ""


def redact(text, key=None):
    """Remove the API key from any string destined for a log or an error.

    Only the *known* key is replaced. An earlier version also blanked every
    64-hex token, but VirusTotal hashes are 64 hex characters too, so that
    destroyed the file identifiers in error messages while adding no real
    protection. Callers that know the key should pass it.
    """
    if not text:
        return text
    out = str(text)
    if key and len(str(key)) >= 8:
        out = out.replace(str(key), "<redacted>")
    return out
