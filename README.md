# webscan

Authenticated web-application reconnaissance and DAST scanner for **authorized**
security testing. It logs in, crawls everything reachable, pulls endpoints out of
HTML / JavaScript / API specs, runs non-destructive vulnerability checks, and
writes a report with evidence, reproduction, and remediation.

## Scope and intent

- Run it **only** against systems you own or have written permission to test.
- It is **scope-locked** to the host(s) you name and refuses to send requests
  anywhere else. Logout links are excluded so the session survives the crawl.
- Checks are **detection-first and non-destructive**: they look for signals
  (error strings, reflected markers, response differentials, missing headers),
  they do not exfiltrate data, drop tables, run commands, or brute-force logins.
- Every finding is a **lead to verify by hand**, not a confirmed breach.
  Expect false positives; confirm before you put anything in a report.

This is a lightweight first pass, not a replacement for Burp Suite, OWASP ZAP,
Nuclei, or sqlmap. Use those to confirm and go deeper on what this surfaces.

## Install

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install requests beautifulsoup4
```

## Usage

Form login (most apps):

```bash
python webscan.py https://staging.example.com \
  --login-url https://staging.example.com/login \
  --username qa_user --password 'REDACTED' \
  --user-field email --pass-field password \
  --login-marker "Sign out" \
  --yes-i-am-authorized
```

JSON/API login (captures a bearer token automatically):

```bash
python webscan.py https://staging-api.example.com \
  --login-url https://staging-api.example.com/api/auth/login \
  --login-kind json --user-field email --password 'REDACTED' \
  --username qa_user --yes-i-am-authorized
```

Pass creds via environment instead of argv (keeps them out of shell history / `ps`):

```bash
python webscan.py https://staging.example.com \
  --login-url .../login --username "$QA_USER" --password "$QA_PASS" \
  --yes-i-am-authorized
```

### Incident support: two passes on a UAT copy

Pass 1 maps the app and hunts for backdoors with read-only requests:

```bash
python webscan.py https://uat.client.example \
  --login-url https://uat.client.example/login \
  --username "$QA_USER" --password "$QA_PASS" \
  --user-field USERFIELD --pass-field PASSFIELD --login-marker "Sign out" \
  --no-active --backdoor-hunt --wordlist raft-medium-directories.txt \
  --out pass1_map
```

Pass 2 adds the injection checks on URL parameters and forms:

```bash
python webscan.py https://uat.client.example \
  --login-url https://uat.client.example/login \
  --username "$QA_USER" --password "$QA_PASS" \
  --user-field USERFIELD --pass-field PASSFIELD --login-marker "Sign out" \
  --test-forms --aggressive --backdoor-hunt \
  --wordlist raft-medium-directories.txt --out pass2_active
```

`--test-forms` submits forms, so it creates test records. It skips login,
password and delete/remove/payment forms. Use it on lower environments only.

A backdoor the attacker planted lives where they planted it. UAT shows the
weakness in the code; only production's file system and logs show the implant.

### Useful flags

| Flag | What it does |
|---|---|
| `--login-marker "text"` | String that only shows when authed; confirms login worked |
| `--login-field name=value` | Extra login fields (tenant, otp stub, hidden inputs); repeatable |
| `--scope host` | Add another in-scope host (SPA + API on different subdomains); repeatable |
| `--depth N` / `--max-pages N` | How deep / how wide the crawl goes |
| `--rate N` / `--threads N` | Throttle so you don't overload the env |
| `--no-active` | Discovery + passive checks only (no injection probes) |
| `--test-forms` | Also submit forms with harmless markers (creates test records) |
| `--backdoor-hunt` | Read-only probes for web shells and unexpected executable files |
| `--cookie "a=b; c=d"` | Use an existing session cookie instead of logging in (SSO/MFA) |
| `--aggressive` | Adds a bounded time-based blind-SQLi probe (slower, noisier) |
| `--wordlist path` | Your own content-discovery list (defaults to a small built-in one) |
| `--exclude regex` | Skip URLs matching a pattern; repeatable |
| `--insecure` | Skip TLS verification (self-signed lower envs) |

## What it finds

- **Surface:** endpoints from crawl, inline/served JS, OpenAPI/Swagger specs,
  robots/sitemap, and a content-discovery wordlist; every form with its fields.
- **Passive:** missing security headers, weak cookie flags, version disclosure,
  stack traces / verbose errors, directory listing, permissive CORS, exposed
  sensitive files (`.env`, `.git/HEAD`, etc.).
- **Active (safe):** reflected-input-without-encoding (possible XSS), error- and
  boolean-based SQLi signals, open redirect, endpoints reachable without a
  session, POST forms missing anti-CSRF tokens.

## Output

Written to `--out` (default `webscan_report/`):

- `report.html` — triage view, color-coded by severity
- `report.md` — findings + full endpoint inventory
- `report.json` — machine-readable (feed into your tracker / pipeline)

Each finding carries: severity, confidence, location, evidence, a `curl`
reproduction, and a remediation note.

## Notes / extension points

- No auth brute force, no DoS, no destructive payloads — by design.
- Handles form and JSON login with CSRF-token and bearer-token capture. For
  OAuth/SSO or multi-step MFA, script the login separately and feed the tool a
  session cookie (drop it into `Http._cookies`) or extend `Authenticator`.
- GraphQL, WebSocket, and parameter-level fuzzing on POST bodies are not covered
  here; add them under `VulnScanner` if your target needs them.
