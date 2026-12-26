#!/usr/bin/env python3
"""vt-check - ask VirusTotal about a file, URL, domain or IP.

Hash-first: a local file is hashed and looked up, so the bytes never leave
your machine unless you pass --upload and the hash is unknown.

    python3 vt-check.py ~/Downloads/setup.exe
    python3 vt-check.py https://example.com/thing.zip
    python3 vt-check.py example.com
    python3 vt-check.py 1.2.3.4
    python3 vt-check.py -f urls.txt --csv out.csv      # bulk, rate-limited

Exit codes: 0 clean/unknown, 1 suspicious/grey, 2 malicious, 3 error.
"""

from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import os
import pathlib
import sys

import report as rpt
import vtclient
from vtclient import AuthError, NotFound, VTError

VERSION = "1.1.0"
EXIT = {"clean": 0, "unknown": 0, "grey": 1, "suspicious": 1, "malicious": 2}

BANNER = {
    "clean": ("OK", "clean"),
    "unknown": ("??", "unknown"),
    "grey": ("~", "grey area"),
    "suspicious": ("!", "suspicious"),
    "malicious": ("XX", "malicious"),
}

# Targets are de-duplicated; this stops a pathological list eating all RAM.
MAX_TARGETS = 20000


# --------------------------------------------------------------------------
# classification
# --------------------------------------------------------------------------


def classify(target):
    """Decide what the user pointed us at: file, url, domain or ip.

    Returns (kind, resolved). `kind` is "unknown" when the input is not a
    usable target; `resolved` is the normalised form to query.
    """
    if not isinstance(target, str) or not target.strip():
        return "unknown", target

    # An existing path wins, but a directory is not a file.
    if os.path.exists(target):
        if os.path.isdir(target):
            return "directory", target
        return "file", target

    text = target.strip()

    low = text.lower()
    if low.startswith(("http://", "https://")):
        try:
            return "url", vtclient.validate_url(text)
        except VTError:
            return "unknown", target
    if "://" in low:
        # file://, ftp://, javascript: ... never valid VirusTotal targets
        return "unknown", target

    # Bracketed or bare IPv6, then IPv4.
    candidate = text[1:-1] if text.startswith("[") and text.endswith("]") else text
    if ":" in candidate:
        try:
            return "ip", str(ipaddress.ip_address(candidate))
        except ValueError:
            return "unknown", target

    if any(ch.isspace() for ch in text):
        return "unknown", target

    try:
        ipaddress.ip_address(text)
        return "ip", text
    except ValueError:
        pass

    if "." in text:
        try:
            return "domain", vtclient.validate_domain(text)
        except VTError:
            return "unknown", target
    return "unknown", target


# --------------------------------------------------------------------------
# lookup
# --------------------------------------------------------------------------


def _unknown_stub(kind, ident, reason, link=""):
    return {
        "kind": kind,
        "id": ident,
        "verdict": "unknown",
        "reasons": [reason],
        "stats": {},
        "detections": [],
        "suspicious_detections": [],
        "tags": [],
        "link": link,
    }


def lookup(client, kind, target, upload=False, premium=False, refresh=False):
    if kind == "file":
        try:
            digest = vtclient.sha256_file(target)
        except OSError as exc:
            raise VTError(f"cannot read {target}: {exc}") from None
        try:
            return digest, rpt.summarise_file(client.file_report(digest, refresh=refresh))
        except NotFound:
            if not upload:
                return digest, _unknown_stub(
                    "file",
                    digest,
                    "hash not in VirusTotal - pass --upload to submit it",
                    f"https://www.virustotal.com/gui/file/{digest}",
                )
            print(f"  uploading {pathlib.Path(target).name} ...", file=sys.stderr)
            resp = client.upload_file(target, premium=premium)
            aid = (resp.get("data") or {}).get("id") if isinstance(resp, dict) else None
            if not aid:
                raise VTError("upload accepted but no analysis id returned")
            client.wait_analysis(aid)
            return digest, rpt.summarise_file(client.file_report(digest, refresh=True))

    if kind == "url":
        try:
            return target, rpt.summarise_url(client.url_report(target, refresh=refresh))
        except NotFound:
            if not upload:
                return target, _unknown_stub(
                    "url",
                    target,
                    "URL not in VirusTotal - pass --upload to submit it",
                    "https://www.virustotal.com/gui/home/url",
                )
            print("  submitting URL ...", file=sys.stderr)
            resp = client.scan_url(target)
            aid = (resp.get("data") or {}).get("id") if isinstance(resp, dict) else None
            if not aid:
                raise VTError("URL submission accepted but no analysis id returned")
            client.wait_analysis(aid, timeout=120)
            return target, rpt.summarise_url(client.url_report(target, refresh=True))

    if kind == "domain":
        return target, rpt.summarise_domain(client.domain_report(target, refresh=refresh))

    if kind == "ip":
        return target, rpt.summarise_ip(client.ip_report(target, refresh=refresh))

    raise VTError(f"cannot classify {target!r} - not a file, URL, domain or IP")


# --------------------------------------------------------------------------
# rendering
# --------------------------------------------------------------------------


def render(result, label=None, show_detections=True, limit=rpt.DETECTION_DISPLAY_LIMIT):
    verdict = result.get("verdict", "unknown")
    mark, word = BANNER.get(verdict, ("??", verdict))
    stats = result.get("stats") or {}
    lines = []

    head = f"[{mark}] {word.upper():<10}"
    if stats.get("total"):
        head += f" {stats.get('malicious', 0)}/{stats.get('completed', stats['total'])} engines"
        if stats.get("incomplete"):
            head += f" (+{stats['incomplete']} no result)"
    lines.append(head + (f"   {label}" if label else ""))

    ident = result.get("id") or ""
    if result.get("kind") == "file":
        if result.get("names"):
            lines.append(f"     name    {result['names'][0]}")
        lines.append(f"     sha256  {ident}")
        if result.get("size"):
            extra = result.get("type") or ""
            lines.append(f"     size    {_human(result['size'])}  {extra}".rstrip())
        if result.get("first_seen") and result["first_seen"] != "?":
            lines.append(f"     seen    {result['first_seen']} -> {result.get('last_seen', '?')}")
    elif ident:
        lines.append(f"     target  {ident}")

    for reason in result.get("reasons", []):
        lines.append(f"     - {reason}")

    detections = result.get("detections") or []
    if show_detections and detections:
        lines.append("     detections:")
        for engine, name in detections[:limit]:
            flag = " (noisy)" if engine in rpt.NOISY_ENGINES else ""
            lines.append(f"       {engine:<22} {name or 'malicious'}{flag}")
        if len(detections) > limit:
            lines.append(f"       ... and {len(detections) - limit} more")

    sus = result.get("suspicious_detections") or []
    if show_detections and sus and not any(
        "not confirmed" in r for r in result.get("reasons", [])
    ):
        lines.append("     suspicious (not confirmed malicious):")
        for engine, name in sus[:limit]:
            lines.append(f"       {engine:<22} {name or 'suspicious'}")

    if result.get("tags"):
        lines.append("     tags    " + ", ".join(result["tags"]))
    if result.get("link"):
        lines.append(f"     {result['link']}")
    return "\n".join(lines)


def _human(size):
    try:
        size = float(size)
    except (TypeError, ValueError):
        return "?"
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} GB"


def render_json(results):
    return json.dumps(results, indent=2, ensure_ascii=False, default=str)


# --------------------------------------------------------------------------
# main
# --------------------------------------------------------------------------


class _Parser(argparse.ArgumentParser):
    """ArgumentParser whose usage errors exit 3, not argparse's default 2.

    Exit code 2 means "malicious" in this tool, so a mistyped flag must not be
    reported as a malware finding.
    """

    def error(self, message):
        self.print_usage(sys.stderr)
        self.exit(3, f"{self.prog}: error: {message}\n")


def build_parser():
    p = _Parser(
        prog="vt-check",
        description="Check files, URLs, domains and IPs against VirusTotal.",
        epilog=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("targets", nargs="*", help="file path, URL, domain or IP")
    p.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    p.add_argument("-f", "--file", dest="list_file", help="read targets from a file, one per line")
    p.add_argument(
        "--upload",
        action="store_true",
        help="submit unknown files/URLs to VirusTotal (the data leaves this machine)",
    )
    p.add_argument("--premium", action="store_true", help="use the 650 MB upload limit (requires --upload)")
    p.add_argument("--refresh", action="store_true", help="ignore the local cache")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.add_argument("--csv", metavar="PATH", help="write a CSV summary")
    p.add_argument("--quiet", action="store_true", help="one line per target")
    p.add_argument("--no-detections", action="store_true", help="hide the per-engine list")
    p.add_argument("--key", help="API key (else $VT_API_KEY or ~/.config/vt-check/api_key)")
    p.add_argument("--per-minute", type=int, default=4, help="rate limit, default 4 (free tier); 0 disables")
    p.add_argument("--ttl", type=float, default=7 * 86400, help="cache lifetime in seconds, 0 = never expire")
    p.add_argument("--timeout", type=float, default=60.0, help="per-request timeout in seconds")
    return p


def validate_args(parser, args):
    """Reject nonsensical option combinations before any network activity."""
    if args.per_minute < 0:
        parser.error("--per-minute must be zero or positive")
    if args.ttl < 0:
        parser.error("--ttl must be zero or positive")
    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    if args.premium and not args.upload:
        parser.error("--premium only applies to uploads; add --upload or drop --premium")
    return args


def read_targets(args, warn=None):
    """Collect targets from argv and/or a list file, preserving order.

    The list file is streamed line by line so a very large file cannot exhaust
    memory. Reaching MAX_TARGETS is reported explicitly rather than silently
    dropping the rest of the input.
    """
    targets = list(args.targets)
    truncated = False
    if args.list_file:
        try:
            with open(args.list_file, "r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    targets.append(line)
                    if len(targets) > MAX_TARGETS:
                        truncated = True
                        break
        except OSError as exc:
            raise VTError(f"cannot read {args.list_file}: {exc}") from None

    seen, out = set(), []
    for t in targets:
        if t in seen:
            continue
        seen.add(t)
        out.append(t)
        if len(out) >= MAX_TARGETS:
            truncated = True
            break

    if truncated and warn:
        warn(
            f"warning: target limit of {MAX_TARGETS} reached; "
            "remaining targets were not processed"
        )
    return out


def main(argv=None, client=None):
    """Run the CLI. `client` is injectable so tests never patch module globals."""
    parser = build_parser()
    args = parser.parse_args(argv)
    validate_args(parser, args)
    try:
        targets = read_targets(args, warn=lambda msg: print(msg, file=sys.stderr))
    except VTError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 3

    if not targets:
        parser.print_help()
        return 3

    if client is None:
        try:
            key = vtclient.load_api_key(args.key)
            client = vtclient.VT(
                key,
                per_minute=args.per_minute,
                ttl=args.ttl,
                timeout=args.timeout,
            )
        except AuthError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 3

    results = []
    failures = []
    worst = 0
    # The key is only known when this function created the client; tests inject
    # a client directly. Passing it lets redact() strip exactly that value.
    secret = getattr(client, "api_key", None)
    for i, target in enumerate(targets, 1):
        if len(targets) > 1 and not args.quiet and not args.json:
            print(f"\n[{i}/{len(targets)}] {target}")
        try:
            kind, resolved = classify(target)
            if kind in ("unknown", "directory"):
                why = (
                    "is a directory, not a file"
                    if kind == "directory"
                    else "is not a file, URL, domain or IP"
                )
                print(f"  skipped: {target!r} {why}", file=sys.stderr)
                failures.append({"target": target, "error": why})
                worst = max(worst, 3)
                continue
            _ident, result = lookup(
                client, kind, resolved, upload=args.upload, premium=args.premium,
                refresh=args.refresh,
            )
        except AuthError as exc:
            # An auth failure will repeat for every remaining target, so stop.
            # Collected results are still emitted below: returning here would
            # leave JSON mode with empty stdout, which is not valid JSON.
            message = vtclient.redact(str(exc), secret)
            print(f"error: {message}", file=sys.stderr)
            failures.append({"target": target, "error": message})
            worst = max(worst, 3)
            break
        except VTError as exc:
            message = vtclient.redact(str(exc), secret)
            print(f"  failed: {message}", file=sys.stderr)
            failures.append({"target": target, "error": message})
            worst = max(worst, 3)
            continue
        except OSError as exc:
            message = vtclient.redact(str(exc), secret)
            print(f"  failed: {message}", file=sys.stderr)
            failures.append({"target": target, "error": message})
            worst = max(worst, 3)
            continue

        result["target"] = target
        results.append(result)
        worst = max(worst, EXIT.get(result.get("verdict"), 1))

        if args.json:
            continue
        if args.quiet:
            stats = result.get("stats") or {}
            mark = BANNER.get(result.get("verdict"), ("??",))[0]
            # Malicious and suspicious are shown separately: collapsing them
            # hides the difference between confirmed and unconfirmed reports.
            print(
                f"{mark:<3} {result.get('verdict', 'unknown'):<10} "
                f"{stats.get('malicious', 0)}/"
                f"{stats.get('completed', stats.get('total', 0))} engines, "
                f"{stats.get('suspicious', 0)} suspicious  {target}"
            )
        else:
            print(render(result, show_detections=not args.no_detections))

    if args.json:
        # Top level stays a list for backward compatibility. Failed targets
        # appear as entries with verdict "error", so the document is always
        # valid JSON and nothing is silently dropped.
        payload = list(results)
        for f in failures:
            payload.append(
                {
                    "kind": "error",
                    "target": f.get("target", ""),
                    "verdict": "error",
                    "reasons": [f.get("error", "failed")],
                    "stats": {},
                    "detections": [],
                    "suspicious_detections": [],
                    "tags": [],
                    "link": "",
                }
            )
        print(render_json(payload))

    if args.csv:
        if not _write_csv(args.csv, results, failures):
            # A requested artifact that could not be produced is an error.
            worst = max(worst, 3)

    if not args.quiet and not args.json:
        if getattr(client, "requests_made", 0):
            print(f"\n{client.requests_made} API request(s) this run.", file=sys.stderr)
        if failures:
            print(f"{len(failures)} target(s) failed.", file=sys.stderr)

    return worst


def _write_csv(path, results, failures=None):
    """Write the CSV summary. Returns False when the file could not be written."""
    fields = [
        "target", "kind", "verdict", "malicious", "suspicious",
        "completed", "total", "id", "error", "link",
    ]
    try:
        with open(path, "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=fields)
            w.writeheader()
            for r in results:
                stats = r.get("stats") or {}
                w.writerow(
                    {
                        "target": r.get("target", ""),
                        "kind": r.get("kind", ""),
                        "verdict": r.get("verdict", ""),
                        "malicious": stats.get("malicious", 0),
                        "suspicious": stats.get("suspicious", 0),
                        "completed": stats.get("completed", stats.get("total", 0)),
                        "total": stats.get("total", 0),
                        "id": r.get("id", ""),
                        "error": "",
                        "link": r.get("link", ""),
                    }
                )
            for f in failures or []:
                w.writerow(
                    {
                        "target": f.get("target", ""),
                        "kind": "",
                        "verdict": "error",
                        "malicious": 0,
                        "suspicious": 0,
                        "completed": 0,
                        "total": 0,
                        "id": "",
                        "error": f.get("error", ""),
                        "link": "",
                    }
                )
    except OSError as exc:
        print(f"error: cannot write {path}: {exc}", file=sys.stderr)
        return False
    print(f"wrote {path} ({len(results) + len(failures or [])} row(s))", file=sys.stderr)
    return True


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
