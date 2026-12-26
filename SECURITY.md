# Security Policy

## Reporting a vulnerability

Please report security issues privately through the repository's **Security**
tab ("Report a vulnerability" / GitHub Security Advisories). Do not open a
public issue for a vulnerability, and never paste a real VirusTotal API key
into an issue, pull request, or log.

## API key handling

- The key is sent only to `https://www.virustotal.com/api/v3` over HTTPS.
- `--key` beats `$VT_API_KEY`, which beats `~/.config/vt-check/api_key` and
  `~/.vtkey`.
- Keys are never written to the response cache or rate-limit state, never
  included in `repr()`/`str()` of the client, and redacted from error output.
- A key file readable by other users triggers a warning on stderr; run
  `chmod 600` on it.
- Placeholder values (`PASTE_YOUR_KEY_HERE`, `YOUR_KEY`, ...) are ignored.

## Uploads

Uploading submits a sample to VirusTotal's public corpus. Only use `--upload`
on files you are allowed to share publicly; the default hash-first lookup
never sends file bytes off your machine.
