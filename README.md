# lure-inspector

[![tests](https://github.com/ilknur-brktii/lure-inspector/actions/workflows/ci.yml/badge.svg)](https://github.com/ilknur-brktii/lure-inspector/actions/workflows/ci.yml)
![python](https://img.shields.io/badge/python-3.10%2B-blue)
![dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)

**Got a "document" as an `.html` file, an odd SVG, or a link you don't trust? Check it without opening it.**

lure-inspector reads suspicious HTML/SVG attachments, saved emails (`.eml`) and links, and tells you
in plain language whether they look like phishing and why. Nothing is ever executed, rendered or
downloaded.

```bash
pip install git+https://github.com/ilknur-brktii/lure-inspector
lure-inspector Invoice_8812.html
```

![Sample report](docs/report-preview.png)

## Why this exists

A few days after I published my first gigs on a freelance marketplace, "clients" started sending me
"project briefs" as `.html` attachments and Netlify links. All of them had the hallmarks of a
credential-phishing lure. Freelancers, small shops and support desks get these every week, and the usual advice ("just
don't open it") doesn't tell you **what** the file does or how worried to be.

These kits follow a familiar pattern. They hide a fake Microsoft, Adobe or marketplace login inside
base64 or escaped strings, fill in your email from the link so it looks personal, block right-click,
and post whatever you type straight to a Telegram bot. lure-inspector looks for exactly those habits.

## What it detects

| Signal | Examples |
|---|---|
| **Credential harvesting** | password and card fields, forms that post to another server, `mailto:` forms |
| **Exfiltration** | Telegram bot API, Discord webhooks, Formspree/Getform/Apps Script endpoints, scripts that send typed passwords |
| **Victim profiling** | IP and geolocation lookups (ipapi, ipinfo, ipify …), email address pre-filled from the URL |
| **Hidden layers** | HTML hidden in `atob()`/base64, percent-encoding, `\x` and `\u` escapes, `String.fromCharCode`; decoded recursively and analysed again |
| **Obfuscation and anti-analysis** | `eval`, `new Function`, `document.write(unescape(…))`, blocked right-click / F12 / Ctrl+U, `debugger` traps |
| **Impersonation** | Microsoft, Adobe, DocuSign, PayPal, Fiverr, Upwork, Google, Apple and other brands on a login page; look-alike domains |
| **Suspicious links** | free hosting and tunnels (Netlify, Vercel, Pages, ngrok …), punycode, raw IPs, `@` tricks, shorteners, abused TLDs, link text that shows a different domain |
| **Email** (`.eml`) | display-name spoofing, Reply-To on another domain, SPF/DKIM/DMARC failures, HTML/SVG attachments, dangerous types (`.iso`, `.lnk`, `.js`, `.hta` …) |
| **SVG smuggling** | scripts or HTML forms inside an image |

Every signal has a weight. The total gives one of three verdicts: **DANGEROUS** (≥ 60),
**SUSPICIOUS** (≥ 25) or **NO STRONG SIGNS**. Each verdict comes with plain advice, for example
what to do if you already typed your password.

## Usage

```bash
lure-inspector suspicious.html                 # one file
lure-inspector message.eml                     # a saved email, attachments included
lure-inspector downloads/ --html report.html   # every HTML/SVG/EML file in a folder
lure-inspector "https://docs-share-0042.netlify.app/?e=you@example.com"   # judged by address only
lure-inspector file.html --json -              # machine-readable output
```

Exit codes: `0` no strong signs, `1` suspicious, `2` dangerous, `3` input error. That makes it
easy to plug into a mail filter or a triage script.

All extracted URLs, domains and emails are **defanged** (`hxxps://evil[.]example`) so the report
can't be clicked by accident. Bot tokens are shortened in the explanations. The full (defanged) URL
stays in the indicator list so you can report it to the abuse team.

## Safe by design

- Pure static analysis with Python's standard library. No browser engine, no JavaScript engine, no network.
- Files are read up to 10 MB and decoding is limited in depth and size, so a crafted file can't make it run forever.
- URLs given on the command line are **never** opened. Only the address is analysed.

## Limits

Static analysis can be fooled by a kit that loads everything from a server at runtime, and a clean
result is not proof of safety. When the verdict is "no strong signs" but the message still feels
wrong, trust that feeling.

## Development

```bash
pip install -e ".[dev]"
pytest
```

The test fixtures are small, inert look-alikes of real kits. Every endpoint in them is a reserved
example domain or a fake token.

## License

MIT

---

I build security tooling and automation. Reach out on [Fiverr](https://www.fiverr.com/lknurbereket).
