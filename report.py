#!/usr/bin/env python3
"""Turn VirusTotal JSON into a human verdict.

Design note: the detection *ratio* is the least trustworthy number on the
page. A 3/70 hit on a niche installer is usually a heuristic false positive,
and 0/70 means "nobody has flagged it yet", not "clean". So the verdict here
weighs the things that actually carry signal: which engines fired, whether
they agree on a *meaningful* family name, when it was first seen, and how much
of the analysis actually completed.

Two policies are deliberate and documented here because they are the whole
point of the module:

**Denominator.** Detection ratios are computed over *completed* engine results
only (malicious + suspicious + undetected + harmless). Engines that timed out,
failed, or cannot handle the file type are excluded from the denominator and
reported separately. A report where nothing completed is `unknown`, never
`clean` - absence of evidence is not evidence of absence.

**Engine reputation.** A small, documented set of engines is discounted because
they are known to fire on packed installers, hobby binaries and cracktools.
Unknown engines are treated as fully credible: the default is trust, not
suspicion. Only engines on the list lose weight, and the report says so.

Verdicts:

    clean       enough completed analysis, no detections. Never a guarantee.
    unknown     insufficient analysis, or no meaningful information.
    grey        credible evidence of potentially-unwanted / dual-use software.
    suspicious  concerning evidence without enough confirmation.
    malicious   strong evidence of malicious activity.
"""

from __future__ import annotations

import datetime as _dt
import re
import urllib.parse

# How many detections to *show*. Classification always considers all of them.
DETECTION_DISPLAY_LIMIT = 8

# A "clean" verdict needs at least this many completed engine results.
# Below this we say `unknown`, because "3 engines saw nothing" is not evidence.
MIN_COMPLETED_FOR_CLEAN = 5

# Fraction of completed engines that must agree before a detection ratio alone
# justifies `malicious`.
MALICIOUS_RATIO = 0.08

# --------------------------------------------------------------------------
# Engine reputation policy
# --------------------------------------------------------------------------
#
# Discounted engines. Justification per entry is the same: these are widely
# observed to flag packed installers, unsigned hobby binaries, cracktools and
# niche utilities as malicious. Their hits are reported and counted, but they
# do not on their own escalate a verdict.
#
# Deliberately NOT on this list: CrowdStrike Falcon, SentinelOne, APEX,
# Trustlook, Acronis, Trapmine, SecureAge. Those were previously discounted
# here without justification; they are credible engines and their hits must
# count. Adding an engine to this set is a claim that needs evidence.
NOISY_ENGINES = {
    "Bkav",
    "Jiangmin",
    "MaxSecure",
    "NANO-Antivirus",
    "Rising",
    "VBA32",
    "Zillya",
    "Cynet",
    "AhnLab-V3",
}

# Labels that mean "dual-use / potentially unwanted", matched on whole tokens
# only. Never substring matching: `Trojan.Generic` must not read as grey.
GREY_FAMILIES = {
    "riskware",
    "hacktool",
    "hacktoolkit",
    "crack",
    "cracked",
    "keygen",
    "patcher",
    "pua",
    "pup",
    "adware",
    "unwanted",
    "misleading",
    "coinminer",
    "remoteadmin",
    "remoteadministrator",
    "ultrasurf",
    "miner",
    "bundleware",
    "spigot",
}

# Tokens that identify a platform, not a malware family.
PLATFORM_TOKENS = {
    "win", "win16", "win32", "win64", "w32", "w64", "windows",
    "dos", "linux", "unix", "osx", "macos", "mac", "android",
    "java", "js", "javascript", "script", "html", "vbs", "php",
    "python", "perl", "ruby", "msil", "dotnet", "net", "mono",
    "x86", "x64", "i386", "i686", "amd64", "arm", "arm64", "mips",
    "elf", "pe", "peexe", "pedll", "macho", "pdf", "office", "doc",
    "docx", "xls", "xlsx", "ppt", "hta", "chm", "jar", "apk", "dex",
    "bscript", "wscript", "ps1", "powershell", "batch", "bat",
}

# Tokens that carry no family identity. If a detection name contains nothing
# but these, it cannot establish family consensus.
GENERIC_FAMILY_TOKENS = {
    "trojan", "virus", "worm", "malware", "malicious", "suspicious",
    "generic", "generickd", "generickd", "gen", "heur", "heuristic",
    "agent", "downloader", "dropper", "packed", "obfuscated", "obfuscator",
    "variant", "based", "multi", "ml", "ai", "score", "high", "low", "med",
    "medium", "bad", "unsafe", "unknown", "unnamed", "susp", "possible",
    "potential", "potentially", "unwanted", "pua", "pup", "riskware",
    "hacktool", "adware", "coinminer", "miner", "remoteadmin", "bundleware",
    "spigot", "type", "typeunsupported", "unsupported", "a", "an",
}

_STAT_KEYS = (
    "malicious",
    "suspicious",
    "undetected",
    "harmless",
    "timeout",
    "confirmed-timeout",
    "failure",
    "type-unsupported",
)

# No real VirusTotal report has more engines than this in one bucket. A larger
# number means the response is corrupt or hostile, so the stats are distrusted
# rather than used to justify a confident verdict.
MAX_PLAUSIBLE_ENGINES = 500


# --------------------------------------------------------------------------
# small helpers
# --------------------------------------------------------------------------


def _parse_stat(value):
    """Parse one statistics counter.

    Returns (value, ok). `ok` is False when a value was present but unusable
    (boolean, negative, NaN, non-numeric) — that is a data-quality problem, not
    a zero. Coercing it to 0 would fabricate "no detections", so the caller
    marks the whole report untrustworthy instead.
    """
    if value is None:
        return 0, True
    if isinstance(value, bool):
        return 0, False
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            return 0, False
    try:
        number = int(value)
    except (TypeError, ValueError):
        return 0, False
    if number < 0:
        return 0, False
    return number, True


def _as_dict(value):
    return value if isinstance(value, dict) else {}


def _str_list(value, limit):
    if not isinstance(value, (list, tuple)):
        return []
    out = []
    for item in value:
        if isinstance(item, str) and item:
            out.append(item)
        if len(out) >= limit:
            break
    return out


def _ts(value):
    if not value:
        return None
    try:
        return _dt.datetime.fromtimestamp(int(value), _dt.timezone.utc)
    except (TypeError, ValueError, OSError, OverflowError):
        return None


def _fmt_date(dt):
    return dt.strftime("%Y-%m-%d") if dt else "?"


def _age_days(dt):
    """Days since `dt`. Negative (future) timestamps yield None, not -N."""
    if not dt:
        return None
    days = (_dt.datetime.now(_dt.timezone.utc) - dt).days
    return days if days >= 0 else None


def _natural(text):
    """'E10' sorts after 'E9', not after 'E1'."""
    return [
        int(part) if part.isdigit() else part.lower()
        for part in re.split(r"(\d+)", str(text))
    ]


def _norm_url(value):
    """Normalise a URL for comparison: scheme, host, port, path, query."""
    if not isinstance(value, str) or not value.strip():
        return ""
    try:
        parts = urllib.parse.urlsplit(value.strip())
    except ValueError:
        return ""
    scheme = (parts.scheme or "").lower()
    host = (parts.hostname or "").lower()
    try:
        port = parts.port
    except ValueError:
        return ""
    # IPv6 literals must stay bracketed, otherwise host:port is ambiguous and
    # two different URLs can normalise to the same string.
    if ":" in host:
        host = f"[{host}]"
    if port and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        host = f"{host}:{port}"
    path = parts.path or "/"
    query = f"?{parts.query}" if parts.query else ""
    return f"{scheme}://{host}{path}{query}"


# --------------------------------------------------------------------------
# statistics
# --------------------------------------------------------------------------


def _stats(attrs):
    """Split engine statistics into completed and incomplete buckets.

    `completed` is the denominator for every ratio in this module: engines that
    actually produced a verdict (malicious/suspicious/undetected/harmless).
    `incomplete` covers timeout, confirmed-timeout, failure and
    type-unsupported, which say nothing about the file.

    `plausible` is False when a counter is unreasonably large, which means the
    response cannot be trusted to justify a confident verdict.
    """
    raw = _as_dict(attrs.get("last_analysis_stats"))
    out = {}
    clean_values = True
    for key in _STAT_KEYS:
        name = key.replace("-", "_")
        value, ok = _parse_stat(raw.get(key))
        out[name] = value
        clean_values = clean_values and ok
    completed = (
        out["malicious"] + out["suspicious"] + out["undetected"] + out["harmless"]
    )
    incomplete = (
        out["timeout"]
        + out["confirmed_timeout"]
        + out["failure"]
        + out["type_unsupported"]
    )
    out["completed"] = completed
    out["incomplete"] = incomplete
    out["total"] = completed + incomplete
    # Every bucket is a non-negative int at this point.
    largest = max(out.values()) if out else 0
    # Why the statistics cannot be trusted, or "" when they are usable.
    if not clean_values:
        out["problem"] = "malformed engine statistics (non-numeric or negative counts)"
    elif out["total"] == 0:
        out["problem"] = "no engine statistics in the response"
    elif out["total"] > MAX_PLAUSIBLE_ENGINES or largest > MAX_PLAUSIBLE_ENGINES:
        out["problem"] = f"implausible engine statistics ({out['total']} engines)"
    else:
        out["problem"] = ""
    out["plausible"] = not out["problem"]
    return out


def _detail_counts(attrs):
    """Count engine categories present in `last_analysis_results`."""
    results = _as_dict(attrs.get("last_analysis_results"))
    counts = {}
    for info in results.values():
        if not isinstance(info, dict):
            continue
        category = info.get("category")
        if isinstance(category, str):
            counts[category] = counts.get(category, 0) + 1
    completed = sum(
        counts.get(key, 0)
        for key in ("malicious", "suspicious", "undetected", "harmless")
    )
    return counts, completed


def _reconcile(attrs, stats, mal_hits, sus_hits):
    """Merge aggregate statistics with the detailed engine results.

    The two views can disagree, and the disagreement is not symmetric:

    * Detail shows a detection the statistics deny -> the statistics are stale
      or wrong, but the detection is real evidence. It is kept.
    * Statistics report more detections than the detail block lists -> the
      detail block is incomplete. The extra detections are kept too, but they
      cannot be attributed to an engine, so they are never discounted as noisy.

    In both cases the higher count wins, because under-reporting detections is
    the failure mode that produces a false `clean`. Nothing is ever dropped.
    """
    _counts, detail_completed = _detail_counts(attrs)
    mal = max(stats["malicious"], len(mal_hits))
    sus = max(stats["suspicious"], len(sus_hits))
    completed = max(stats["completed"], detail_completed)

    notes = []
    if len(mal_hits) > stats["malicious"]:
        notes.append(
            f"{len(mal_hits)} malicious engine result(s) are present but the "
            f"statistics report {stats['malicious']}; the higher count is used"
        )
    if len(sus_hits) > stats["suspicious"]:
        notes.append(
            f"{len(sus_hits)} suspicious engine result(s) are present but the "
            f"statistics report {stats['suspicious']}; the higher count is used"
        )
    unattributed_mal = max(0, mal - len(mal_hits))
    if unattributed_mal:
        notes.append(
            f"statistics report {stats['malicious']} malicious engine(s) but only "
            f"{len(mal_hits)} came with detail; the rest are not discounted"
        )
    unattributed_sus = max(0, sus - len(sus_hits))

    return {
        "malicious": mal,
        "suspicious": sus,
        "completed": completed,
        "unattributed_malicious": unattributed_mal,
        "unattributed_suspicious": unattributed_sus,
        "notes": notes,
    }


def _detections(attrs, category):
    """All engine results in `category`, as sorted (engine, label) pairs."""
    results = _as_dict(attrs.get("last_analysis_results"))
    out = []
    for engine, info in results.items():
        if not isinstance(info, dict):
            continue
        if (info.get("category") or "") != category:
            continue
        label = info.get("result")
        out.append((str(engine), str(label).strip() if isinstance(label, str) else ""))
    out.sort(key=lambda pair: _natural(pair[0]))
    return out


def _tokens(name):
    if not isinstance(name, str):
        return []
    low = name.lower()
    # "not-a-virus:" is a verdict qualifier, not part of the family name.
    low = re.sub(r"not[\s_-]*a[\s_-]*virus:?", " ", low)
    return [part for part in re.split(r"[^a-z0-9]+", low) if part]


def _family_key(name):
    """Reduce a detection label to a family identifier, or "" if none.

    "Trojan:Win32/Wacatac.B!ml" -> "wacatac"
    "Trojan.Win32.Wacatac"      -> "wacatac"
    "HEUR:Trojan.Win32.Generic" -> ""            (no family identity)
    "Trojan.GenericKD.12345"    -> ""            (no family identity)

    Returning "" is important: it means "this label cannot establish family
    agreement", which is what stops two engines saying "Generic" from being
    read as independent confirmation.
    """
    toks = _tokens(name)
    if not toks:
        return ""
    # "HEUR" / "Gen:Heur" marks a heuristic detection: the label describes a
    # behaviour, not a named family, so it cannot establish consensus.
    if "heur" in toks or "heuristic" in toks:
        return ""
    keep = []
    for tok in toks:
        if tok in PLATFORM_TOKENS or tok in GENERIC_FAMILY_TOKENS:
            continue
        if tok.isdigit():
            continue
        if len(tok) < 3:
            # single-letter variant markers ("Wacatac.B") and stray noise
            continue
        # hex-ish build ids like "a1b2c3" carry no family meaning
        if re.fullmatch(r"[0-9a-f]{4,}", tok) and any(ch.isdigit() for ch in tok):
            continue
        keep.append(tok)
    if not keep:
        return ""
    # Prefer the longest distinctive token; earliest wins on ties.
    keep.sort(key=lambda tok: (-len(tok), toks.index(tok)))
    return keep[0]


def _grey_label(name):
    """Return the grey token if this label means dual-use/PUA, else None.

    Whole-token matching only. `Trojan.Generic`, `Malware.AI.123`, `Heur` and
    `Malicious` are NOT grey - they are malware claims, however vague.
    """
    if not isinstance(name, str):
        return None
    if "not-a-virus" in name.lower().replace("_", "-").replace(" ", "-"):
        return "not-a-virus"
    toks = _tokens(name)
    for tok in toks:
        if tok in GREY_FAMILIES:
            return tok
    joined = " ".join(toks)
    if "remote admin" in joined or "remote access" in joined:
        return "remoteadmin"
    if "potentially unwanted" in joined:
        return "pua"
    return None


def _family_consensus(mal_hits):
    """Families claimed by two or more independent credible engines."""
    by_family = {}
    for engine, name in mal_hits:
        key = _family_key(name)
        if not key:
            continue
        by_family.setdefault(key, set()).add(engine)
    return {key: sorted(engines) for key, engines in by_family.items() if len(engines) >= 2}


# --------------------------------------------------------------------------
# verdict engine
# --------------------------------------------------------------------------

# Per-kind differences, kept explicit rather than sprinkled through the logic:
# a URL is one page and a domain one host, so agreement is cheaper to reach
# than for a file where dozens of engines is normal.
_ABSOLUTE_MALICIOUS = {"file": 3, "url": 3, "domain": 3, "ip": 3}


def _incomplete_note(stats):
    """Explain excluded engines - but not when nothing completed at all.

    In that case the verdict reason already says it, and repeating it just
    makes the report noisy.
    """
    if not stats["incomplete"] or stats["completed"] == 0:
        return None
    return (
        f"{stats['incomplete']} engine(s) returned no result "
        f"(timeout/failure); ratio uses {stats['completed']} completed"
    )


def _verdict(kind, what, mal_hits, sus_hits, stats, merged):
    """Single verdict policy shared by files, URLs, domains and IPs.

    `what` is the noun used in reason text ("file", "URL", "domain", "IP").
    `merged` holds the reconciled counts from `_reconcile`, which are the only
    counts this function trusts.

    Every branch is deliberately conservative: when evidence is contradictory,
    thin, or produced only by discounted engines, the verdict moves *down* the
    confidence scale, never up.
    """
    reasons = []
    completed = merged["completed"]
    mal = merged["malicious"]
    sus = merged["suspicious"]
    unattributed_mal = merged["unattributed_malicious"]
    unattributed_sus = merged["unattributed_suspicious"]

    # --- untrustworthy statistics ---------------------------------------
    if not stats.get("plausible", True):
        return "unknown", [
            f"{stats.get('problem') or 'unusable engine statistics'} "
            f"- cannot judge the {what}"
        ]

    # --- nothing completed ----------------------------------------------
    if completed == 0:
        msg = f"no engine completed an analysis of the {what}"
        if stats["incomplete"]:
            msg += f" ({stats['incomplete']} timed out or failed)"
        return "unknown", [msg]

    credible_mal = [pair for pair in mal_hits if pair[0] not in NOISY_ENGINES]
    noisy_mal = [pair for pair in mal_hits if pair[0] in NOISY_ENGINES]
    credible_sus = [pair for pair in sus_hits if pair[0] not in NOISY_ENGINES]

    # Detections with no matching detail cannot be attributed to a known noisy
    # engine, so they count as credible. Discounting them would be guessing.
    effective_mal = len(credible_mal) + unattributed_mal
    effective_sus = len(credible_sus) + unattributed_sus

    # --- nothing flagged --------------------------------------------------
    if mal == 0 and sus == 0:
        if completed >= MIN_COMPLETED_FOR_CLEAN:
            reasons.append(f"0/{completed} completed engines flagged the {what}")
            return "clean", reasons
        reasons.append(
            f"only {completed} engine(s) completed - too few to call it clean"
        )
        return "unknown", reasons

    # --- suspicious only --------------------------------------------------
    # `mal == 0` means no engine reported malware at all; that is different
    # from "some engines did but all of them are discounted", handled below.
    if mal == 0:
        if effective_sus:
            reasons.append(
                f"{effective_sus} credible engine(s) reported suspicious "
                "behaviour but no confirmed malware"
            )
            return "suspicious", reasons
        reasons.append("suspicious reports came only from low-signal engines")
        return "unknown", reasons

    # --- every credible detection is dual-use -----------------------------
    # Only safe when every malicious detection is accounted for; an
    # unattributed detection could be anything.
    grey_hits = [pair for pair in credible_mal if _grey_label(pair[1])]
    if (
        credible_mal
        and unattributed_mal == 0
        and len(grey_hits) == len(credible_mal)
    ):
        labels = sorted({name for _engine, name in grey_hits if name})
        shown = "; ".join(labels[:2])
        reasons.append(
            f"credible engines label the {what} as dual-use/PUA, "
            f"not confirmed malware ({shown})"
        )
        return "grey", reasons

    # --- only discounted engines fired ------------------------------------
    if effective_mal == 0:
        names = ", ".join(engine for engine, _ in noisy_mal[:3])
        reasons.append(f"only low-signal engines fired ({names})")
        return "grey", reasons

    # --- family agreement --------------------------------------------------
    consensus = _family_consensus(credible_mal)
    if consensus:
        for family, engines in sorted(consensus.items()):
            reasons.append(
                f"independent engines agree on family {family} "
                f"({len(engines)} engines: {', '.join(engines[:4])})"
            )
        return "malicious", reasons

    # --- ratio -------------------------------------------------------------
    ratio = effective_mal / completed
    if ratio >= MALICIOUS_RATIO:
        reasons.append(
            f"{effective_mal} of {completed} completed engines flagged the "
            f"{what} ({ratio:.0%})"
        )
        return "malicious", reasons

    # --- absolute count ----------------------------------------------------
    if effective_mal >= _ABSOLUTE_MALICIOUS.get(kind, 3):
        reasons.append(
            f"{effective_mal} independent engines flagged the {what}, "
            "but they disagree on the family"
        )
        return "malicious", reasons

    # --- thin evidence ------------------------------------------------------
    reasons.append(
        f"{effective_mal} credible engine(s) out of {completed} - thin evidence"
    )
    return "suspicious", reasons


def _suspicious_reasons(sus_hits):
    if not sus_hits:
        return []
    credible = [pair for pair in sus_hits if pair[0] not in NOISY_ENGINES]
    if not credible:
        return []
    shown = ", ".join(f"{engine}: {name}" for engine, name in credible[:3] if name)
    if shown:
        return [f"suspicious (not confirmed malicious): {shown}"]
    return [f"{len(credible)} engine(s) reported suspicious behaviour"]


# --------------------------------------------------------------------------
# per-kind summaries
# --------------------------------------------------------------------------


def _empty(kind):
    return {
        "kind": kind,
        "id": "",
        "verdict": "unknown",
        "reasons": ["malformed or empty API response"],
        "stats": {},
        "detections": [],
        "suspicious_detections": [],
        "tags": [],
        "link": "",
    }


def _split(report):
    if not isinstance(report, dict):
        return {}, {}
    data = _as_dict(report.get("data"))
    return data, _as_dict(data.get("attributes"))


def _assess(kind, what, attrs):
    """Parse one report into (stats, verdict, reasons, mal_hits, sus_hits).

    The aggregate statistics and the per-engine results are merged before any
    verdict is computed, so a detection visible in only one of the two views is
    still counted. Disagreements are surfaced as reasons rather than silently
    resolved.
    """
    stats = _stats(attrs)
    mal_hits = _detections(attrs, "malicious")
    sus_hits = _detections(attrs, "suspicious")
    merged = _reconcile(attrs, stats, mal_hits, sus_hits)

    verdict, reasons = _verdict(kind, what, mal_hits, sus_hits, stats, merged)
    reasons = list(reasons)
    reasons.extend(merged["notes"])
    reasons.extend(_suspicious_reasons(sus_hits))
    note = _incomplete_note(stats)
    if note:
        reasons.append(note)
    return stats, verdict, reasons, mal_hits, sus_hits


def summarise_file(report) -> dict:
    data, attrs = _split(report)
    if not attrs:
        return _empty("file")

    stats, verdict, reasons, mal_hits, sus_hits = _assess("file", "file", attrs)

    first_seen = _ts(attrs.get("first_submission_date"))
    last_seen = _ts(attrs.get("last_analysis_date") or attrs.get("last_submission_date"))
    age = _age_days(first_seen)
    # Informational only: age never changes the verdict, so the wording must
    # not imply that it did.
    if age is not None and age < 3:
        reasons.append(f"note: new sample, first seen {age}d ago; verdicts may still change")

    digest = data.get("id") if isinstance(data.get("id"), str) else ""
    if not digest:
        sha = attrs.get("sha256")
        digest = sha if isinstance(sha, str) else ""

    meaningful = attrs.get("meaningful_name")
    if isinstance(meaningful, str) and meaningful:
        names = [meaningful]
    else:
        names = _str_list(attrs.get("names"), 3)

    return {
        "kind": "file",
        "id": digest,
        "names": names,
        "size": attrs.get("size") if isinstance(attrs.get("size"), int) else None,
        "type": attrs.get("type_description") or attrs.get("type_tag") or "",
        "verdict": verdict,
        "reasons": reasons,
        "stats": stats,
        "detections": mal_hits,
        "suspicious_detections": sus_hits,
        "first_seen": _fmt_date(first_seen),
        "last_seen": _fmt_date(last_seen),
        "tags": _str_list(attrs.get("tags"), 6),
        "link": f"https://www.virustotal.com/gui/file/{digest}" if digest else "",
    }


def summarise_url(report) -> dict:
    data, attrs = _split(report)
    if not attrs:
        return _empty("url")

    stats, verdict, reasons, mal_hits, sus_hits = _assess("url", "URL", attrs)

    categories = _as_dict(attrs.get("categories"))
    cats = sorted({c for c in categories.values() if isinstance(c, str) and c})
    if cats:
        reasons.append("categories: " + ", ".join(cats[:4]))

    # Compare the final URL against the *original URL*, never against the
    # object id (which is base64 of the URL and always differs).
    final = attrs.get("last_final_url")
    original = attrs.get("url")
    if isinstance(final, str) and final and isinstance(original, str) and original:
        if _norm_url(final) and _norm_url(final) != _norm_url(original):
            reasons.append(f"redirects to {final}")

    chain = attrs.get("redirection_chain")
    if isinstance(chain, list) and len(chain) > 1:
        reasons.append(f"redirect chain of {len(chain)} hops")

    url = attrs.get("url")
    ident = url if isinstance(url, str) and url else ""
    obj_id = data.get("id") if isinstance(data.get("id"), str) else ""

    return {
        "kind": "url",
        "id": ident or obj_id,
        "verdict": verdict,
        "reasons": reasons,
        "stats": stats,
        "detections": mal_hits,
        "suspicious_detections": sus_hits,
        "last_seen": _fmt_date(_ts(attrs.get("last_analysis_date"))),
        "tags": _str_list(attrs.get("tags"), 6),
        "link": f"https://www.virustotal.com/gui/url/{obj_id}" if obj_id else "",
    }


def _summarise_host(kind, what, report, extra_reasons):
    data, attrs = _split(report)
    if not attrs:
        return _empty(kind)

    stats, verdict, reasons, mal_hits, sus_hits = _assess(kind, what, attrs)

    categories = _as_dict(attrs.get("categories"))
    cats = sorted({c for c in categories.values() if isinstance(c, str) and c})
    if cats:
        reasons.append("categories: " + ", ".join(cats[:4]))

    reasons.extend(extra_reasons(attrs))

    ident = data.get("id") if isinstance(data.get("id"), str) else ""
    slug = "domain" if kind == "domain" else "ip-address"
    return {
        "kind": kind,
        "id": ident,
        "verdict": verdict,
        "reasons": reasons,
        "stats": stats,
        "detections": mal_hits,
        "suspicious_detections": sus_hits,
        "tags": _str_list(attrs.get("tags"), 6),
        "link": f"https://www.virustotal.com/gui/{slug}/{ident}" if ident else "",
    }


def _domain_extras(attrs):
    out = []
    created = _ts(attrs.get("creation_date"))
    if created:
        out.append(f"registered {_fmt_date(created)}")
    registrar = attrs.get("registrar")
    if isinstance(registrar, str) and registrar:
        out.append(f"registrar: {registrar}")
    reputation = attrs.get("reputation")
    if isinstance(reputation, int) and reputation:
        out.append(f"community reputation {reputation}")
    return out


def _ip_extras(attrs):
    out = []
    owner = attrs.get("as_owner")
    asn = attrs.get("asn")
    if isinstance(owner, str) and owner:
        out.append(f"AS{asn if asn is not None else '?'} {owner}")
    country = attrs.get("country")
    if isinstance(country, str) and country:
        out.append(f"country: {country}")
    return out


def summarise_domain(report) -> dict:
    return _summarise_host("domain", "domain", report, _domain_extras)


def summarise_ip(report) -> dict:
    return _summarise_host("ip", "IP", report, _ip_extras)


_SUMMARISERS = {
    "file": summarise_file,
    "url": summarise_url,
    "domain": summarise_domain,
    "ip": summarise_ip,
}


def summarise(report, kind) -> dict:
    try:
        fn = _SUMMARISERS[kind]
    except KeyError:
        raise ValueError(f"unknown report kind: {kind!r}") from None
    return fn(report)
