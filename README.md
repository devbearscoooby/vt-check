<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/banner-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/banner-light.svg">
  <img src="assets/banner-dark.svg" alt="vt-check — ask VirusTotal about a file, URL, domain or IP" width="100%">
</picture>

<br>

[![Python 3.8+](https://img.shields.io/badge/Python-3.8%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Dependencies](https://img.shields.io/badge/dependencies-none-22c55e?style=for-the-badge&logo=opensourceinitiative&logoColor=white)](#install)
[![Tests](https://img.shields.io/badge/tests-207%20passing-14b8a6?style=for-the-badge&logo=githubactions&logoColor=white)](#tests)
[![License](https://img.shields.io/badge/license-MIT-3b82f6?style=for-the-badge&logo=opensourceinitiative&logoColor=white)](LICENSE)

**One command that turns a VirusTotal API key into a verdict you can act on.**

<sub>Standard library only · Python 3.8+ · Linux · macOS · Windows</sub>

<br>

[**Install**](#install) &nbsp;·&nbsp; [**Usage**](#usage) &nbsp;·&nbsp; [**Verdicts**](#how-the-verdict-is-decided) &nbsp;·&nbsp; [**Security**](#security) &nbsp;·&nbsp; [**Tests**](#tests)

</div>

---

> [!TIP]
> **Hash-first by design.** Local files are hashed and looked up by SHA-256. Their bytes never leave your machine unless the hash is unknown *and* you explicitly pass `--upload`.

```sh
python3 vt-check.py ~/Downloads/setup.exe
python3 vt-check.py https://example.com/thing.zip
python3 vt-check.py example.com
python3 vt-check.py 1.2.3.4
```

## ✨ Why vt-check

| | |
|:--|:--|
| 🧬 **Hash first, upload never** | A local file is hashed and looked up by SHA-256, so it stays private and the free tier lasts longer. |
| 🧠 **It reads the verdict for you** | Weighs which engines fired, family agreement, grey-area labels and analysis freshness — not just the detection ratio. |
| ⏳ **Free-tier discipline** | A cross-process sliding-window limiter and a persistent response cache keep you inside 4 requests/minute and 500/day. |

## 💡 The three things that make it useful

### 1. Hash first, upload never (unless you ask)

A local file is hashed and looked up by SHA-256. The bytes only leave your
machine when the hash is unknown *and* you pass `--upload`. That keeps your
files private and keeps you inside the free tier.

### 2. It reads the verdict for you

The detection ratio is the least trustworthy number on the page. A 3/70 hit on
a niche installer is usually a heuristic false positive; 0/70 means "nobody has
flagged it yet", not "clean". So the verdict weighs:

| Signal | Why it matters |
|:--|:--|
| Which engines fired | Bkav, Zillya, VBA32 and friends produce noise; Kaspersky, ESET, Microsoft rarely agree by accident |
| Whether they agree on a *family* | Two engines naming the same family is much stronger than 2/70 sounds |
| Riskware/hacktool/crack labels | "We dislike this tool" is not "this is malware" |
| First-seen date | A sample first seen yesterday still has verdicts settling |

Verdicts: `clean`, `unknown`, `grey` (grey area), `suspicious`, `malicious`.
The engine list marks noisy engines so you can see the discount for yourself.

### 3. It respects the free tier

4 requests/minute, 500/day is easy to blow through by accident. The limiter is a
sliding window persisted to disk, so it survives across separate CLI runs, and
GET responses are cached for 7 days (`--ttl`). Bulk runs just take as long as
they take.

<a id="install"></a>

## 🚀 Install

Nothing to install: clone or download the repository and run `vt-check.py`
with Python 3.8+.

```sh
git clone <repository-url> vt-check
cd vt-check
python3 vt-check.py --help
python3 vt-check.py --version
```

To run it as `vt` from any directory, either let `make install` create a small
wrapper in `~/.local/bin` (override with `make install PREFIX=/usr/local`):

```sh
make install     # writes ~/.local/bin/vt; make sure it is on PATH
vt example.com
```

<details>
<summary><b>Or create the wrapper by hand</b></summary>

<br>

```sh
mkdir -p ~/.local/bin
printf '#!/bin/sh\nexec python3 "%s/vt-check.py" "$@"\n' "$PWD" > ~/.local/bin/vt
chmod +x ~/.local/bin/vt
```

</details>

On Windows, invoke `python vt-check.py ...` directly. Config and cache live
under your user profile (`~\.config\vt-check` and `~\.cache\vt-check` unless
`XDG_CACHE_HOME` is set).

<a id="setup"></a>

## 🔑 Setup

1. Get a free key at <https://www.virustotal.com/gui/my-apikey>.
2. Put it somewhere the tool can find it:

```sh
mkdir -p ~/.config/vt-check
printf '%s\n' 'YOUR_KEY' > ~/.config/vt-check/api_key
chmod 600 ~/.config/vt-check/api_key
```

Or export `VT_API_KEY`, or pass `--key`. First match wins.

> [!NOTE]
> The key file may contain `#` comments and blank lines — the first real line
> is used, and a leftover `PASTE_YOUR_KEY_HERE` placeholder counts as "no key".

## 🎯 Optional aliases

Add these to `~/.bashrc` (or your shell's rc file) if you want short forms:

| Alias | Expands to | Use |
|:--:|:--|:--|
| `vt` | the CLI | full verdict |
| `vtq` | `vt --quiet` | one line per target, good for lists |
| `vtj` | `vt --json` | pipe into `jq` |
| `vtu` | `vt --upload` | submit an unknown file (PUBLIC) |

<a id="usage"></a>

## 🛠 Usage

```sh
# one target, full detail
python3 vt-check.py setup.exe

# bulk from a list, compact output, write a CSV
python3 vt-check.py -f urls.txt --quiet --csv flagged.csv

# script it: 0 clean/unknown, 1 suspicious/grey, 2 malicious, 3 error
python3 vt-check.py --quiet "$URL" || echo "do not open that"

# submit an unknown file (PUBLIC - never do this with private data)
python3 vt-check.py --upload weird.bin

# premium key: bigger uploads, higher rate limit
python3 vt-check.py --per-minute 60 big.iso
```

```console
$ python3 vt-check.py setup.exe
[OK] CLEAN      0/70 engines
     name    setup.exe
     sha256  9f2b…0000
     size    22.9 MB  PE32 executable
     seen    2023-11-14 -> 2024-10-27
     - 0/70 engines flagged it
     tags    peexe, installer
     https://www.virustotal.com/gui/file/9f2b…
```

<details>
<summary><b>Command reference</b></summary>

<br>

| Flag | What it does |
|:--|:--|
| `-f`, `--file PATH` | Read targets from a file, one per line |
| `--upload` | Submit unknown files/URLs to VirusTotal (public) |
| `--premium` | Use the 650 MB upload limit (requires `--upload`) |
| `--refresh` | Ignore the local cache |
| `--json` | Machine-readable output |
| `--csv PATH` | Write a CSV summary |
| `--quiet` | One line per target |
| `--no-detections` | Hide the per-engine list |
| `--key KEY` | API key (else `$VT_API_KEY` or `~/.config/vt-check/api_key`) |
| `--per-minute N` | Rate limit, default `4` (free tier); `0` disables |
| `--ttl SECONDS` | Cache lifetime, default 7 days; `0` never expires |
| `--timeout SECONDS` | Per-request timeout, default `60` |
| `--version` | Print the version and exit |

</details>

<a id="how-the-verdict-is-decided"></a>

## 🧭 How the verdict is decided

This is the part that matters, so it is documented rather than buried.

**Denominator.** Ratios use *completed* engine results only
(malicious + suspicious + undetected + harmless). Engines that timed out,
failed, or cannot analyse the file type are excluded and reported separately.
A report where nothing completed is `unknown`, never `clean`, and fewer than
5 completed results is also `unknown` — "three engines saw nothing" is not
evidence of safety.

**Engine reputation.** A short, documented list of engines (`NOISY_ENGINES`) is
discounted because they are widely observed to fire on packed installers,
cracktools and unsigned hobby binaries. Everything not on that list is treated
as fully credible: the default is trust, not suspicion.

**Family consensus.** A detection label is reduced to a family identifier
(`Trojan:Win32/Wacatac.B!ml` → `wacatac`). Two engines naming the *same* family
is strong evidence. Generic labels (`Trojan.Win32.Generic`, `HEUR:...`,
`Malware.AI.123`) have no family identity and never create consensus.

**Grey vs malicious.** `Riskware`, `HackTool`, `PUA`, `Keygen` and friends are
matched on whole tokens only — `Trojan.Win32.Badware` is malware, not adware.
Grey is only returned when *every* credible detection is dual-use.

**Suspicious ≠ malicious.** Suspicious-category results are listed separately
and never counted as detections.

**Statistics vs. results.** The aggregate `last_analysis_stats` and the
per-engine `last_analysis_results` are merged before any verdict. If either view
shows a detection, it counts — under-reporting detections is what produces a
false `clean`. A detection that the statistics do not corroborate is kept and
called out in the reasons. Detections with no per-engine detail cannot be
attributed to a discounted engine, so they are never treated as noise.

**Corrupt statistics.** Booleans, negative numbers, non-numeric values and
absurd counts are rejected rather than coerced to zero, and the result is
`unknown` — a fabricated "0 detections" would be worse than admitting the
response is unusable.

**Consistent across target types.** The noisy-engine discount, the grey rules
and the suspicious handling apply identically to files, URLs, domains and IPs.

| Verdict | Exit | Meaning |
|:--|:--:|:--|
| ![clean](https://img.shields.io/badge/CLEAN-22c55e?style=flat-square&logoColor=white) | `0` | Enough completed analysis, no detections. Never a guarantee. |
| ![unknown](https://img.shields.io/badge/UNKNOWN-64748b?style=flat-square&logoColor=white) | `0` | Insufficient analysis or information. |
| ![grey](https://img.shields.io/badge/GREY-f59e0b?style=flat-square&logoColor=white) | `1` | Credible evidence of dual-use / potentially unwanted software. |
| ![suspicious](https://img.shields.io/badge/SUSPICIOUS-f97316?style=flat-square&logoColor=white) | `1` | Concerning evidence without enough confirmation. |
| ![malicious](https://img.shields.io/badge/MALICIOUS-dc2626?style=flat-square&logoColor=white) | `2` | Strong evidence of malicious activity. |

> [!IMPORTANT]
> Usage errors (bad flags, invalid values, `--premium` without `--upload`) exit
> `3`, never `2`, so a typo cannot be mistaken for a malware finding. A CSV that
> was requested but could not be written also exits `3`.

<details>
<summary><b>📁 Files</b></summary>

<br>

```text
vt-check.py     CLI: classify target, lookup, render, exit code
vtclient.py     API v3 client: transport, rate limiter, cache, uploads
report.py       JSON -> verdict. The judgement lives here.
tests/          207 unittests, fully mocked, never hit the network
.github/        CI workflow (tests on Python 3.8-3.14)
LICENSE         MIT
Makefile        make test / make check / make install
SECURITY.md     private vulnerability reporting and key handling
```

</details>

<a id="tests"></a>

## ✅ Tests

```sh
python3 -m unittest discover -s tests -q   # or: make test
```

207 tests, a few seconds, no network. Coverage:

- **Verdict policy** — Wacatac normalisation, family consensus past the display
  limit, generic labels never agreeing, grey vs malware, suspicious-only,
  all-timeout, all-failure, too-few-completed, malformed attributes.
- **Concurrency** — the rate limiter is exercised from 10 real subprocesses and
  must admit exactly N requests; cache writes from 8 concurrent processes must
  not corrupt entries.
- **HTTP** — 401/403/404/429/500/502/503/504, numeric and HTTP-date
  `Retry-After`, network errors, no-retry on permanent 4xx.
- **Uploads** — size boundaries, empty files, directories, filename header
  injection.
- **Security** — key precedence, placeholder rejection, world-readable file
  warning, key never in `repr()` or error text, cache/endpoint path traversal.
- **CLI** — directories, invalid domains, IPv4/IPv6, malformed URLs, bulk
  partial failure, JSON validity after failures, exit codes, permission errors.

## ⚠️ Limits worth knowing

> [!CAUTION]
> **Free uploads are public.** Anything you submit enters VirusTotal's corpus
> and is visible to other users. Hash-lookup instead whenever you can.

- **32 MB** upload cap on the free tier (650 MB with `--premium`).
- **Uploads are buffered in memory.** The transport takes a complete body, so a
  premium upload peaks at roughly one file size (~650 MB) of RAM. The body is
  built in a single allocation; the file is never copied twice.
- **Not a sandbox.** VT reports what engines *said*, not what the file *does*.
  For behaviour, open the sample's "Behaviour" tab on the site, or run it in a
  VM.
- A `clean` verdict from a two-hour-old sample is not evidence of anything.

<a id="security"></a>

## 🔐 Security

- The API key is sent only to `https://www.virustotal.com/api/v3` over HTTPS.
- Keys are never written to the cache, printed in output, included in
  `repr()`, or left in unredacted error messages.
- A key file readable by other users is reported on stderr;
  `chmod 600 ~/.config/vt-check/api_key`.
- Report vulnerabilities privately via the repository's Security tab; see
  [SECURITY.md](SECURITY.md). Never put a real API key in an issue or pull
  request.

## 🤝 Contributing

```sh
python3 -m unittest discover -s tests -q
```

Keep the project standard-library only (Python 3.8+) and keep all tests fully
mocked — CI never calls the VirusTotal API. Never commit a real API key or
sample data.

## 📄 License

MIT — see [LICENSE](LICENSE). © vt-check contributors.

<div align="center">

<sub>Built for people who read the report before clicking <b>Run</b>.</sub>
<br>
<sub>MIT licensed · zero dependencies · zero telemetry</sub>

</div>
