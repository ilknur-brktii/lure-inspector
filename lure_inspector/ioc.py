"""Indicator extraction, URL heuristics and defanging."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

URL_RX = re.compile(r"""(?i)\b(?:https?|hxxps?)://[^\s"'<>`\\)]{3,2000}""")
EMAIL_RX = re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}\b")

FREE_HOSTING = (
    "netlify.app", "vercel.app", "pages.dev", "workers.dev", "web.app", "firebaseapp.com",
    "github.io", "glitch.me", "repl.co", "replit.app", "onrender.com", "herokuapp.com",
    "weebly.com", "wixsite.com", "000webhostapp.com", "blogspot.com", "sites.google.com",
    "ngrok.io", "ngrok-free.app", "trycloudflare.com", "ipfs.io", "dweb.link", "r2.dev",
    "surge.sh", "framer.app", "webflow.io", "square.site", "godaddysites.com",
)
SHORTENERS = ("bit.ly", "tinyurl.com", "t.ly", "cutt.ly", "is.gd", "rb.gy", "t.co", "ow.ly",
              "rebrand.ly", "shorturl.at", "s.id", "tiny.cc", "buff.ly", "lnkd.in")
RISKY_TLDS = (".zip", ".mov", ".top", ".xyz", ".click", ".cfd", ".sbs", ".icu", ".rest", ".lol", ".cyou")
EXFIL_HOSTS = {
    "api.telegram.org": ("telegram", "Sends data to a Telegram bot"),
    "discord.com": ("discord", "Sends data to a Discord webhook"),
    "discordapp.com": ("discord", "Sends data to a Discord webhook"),
    "formspree.io": ("formsvc", "Sends form data to a third-party form service"),
    "getform.io": ("formsvc", "Sends form data to a third-party form service"),
    "submit-form.com": ("formsvc", "Sends form data to a third-party form service"),
    "formsubmit.co": ("formsvc", "Sends form data to a third-party form service"),
    "script.google.com": ("formsvc", "Sends data to a Google Apps Script endpoint"),
    "hooks.slack.com": ("formsvc", "Sends data to a Slack webhook"),
}
GEO_HOSTS = ("ipapi.co", "ipinfo.io", "api.ipify.org", "ip-api.com", "geoplugin.net",
             "ipwho.is", "ipgeolocation.io", "extreme-ip-lookup.com", "freegeoip.app")
BRANDS = {
    "microsoft": ("microsoft.com", "live.com", "office.com", "microsoftonline.com", "outlook.com", "sharepoint.com"),
    "office 365": ("office.com", "microsoftonline.com"),
    "outlook": ("outlook.com", "live.com", "office.com"),
    "onedrive": ("live.com", "onedrive.com", "sharepoint.com"),
    "sharepoint": ("sharepoint.com",),
    "adobe": ("adobe.com",),
    "docusign": ("docusign.com", "docusign.net"),
    "paypal": ("paypal.com",),
    "fiverr": ("fiverr.com",),
    "upwork": ("upwork.com",),
    "google": ("google.com", "gmail.com", "googleusercontent.com"),
    "gmail": ("google.com", "gmail.com"),
    "apple": ("apple.com", "icloud.com"),
    "icloud": ("apple.com", "icloud.com"),
    "dropbox": ("dropbox.com",),
    "wetransfer": ("wetransfer.com",),
    "netflix": ("netflix.com",),
    "amazon": ("amazon.com",),
    "binance": ("binance.com",),
    "coinbase": ("coinbase.com",),
    "metamask": ("metamask.io",),
    "dhl": ("dhl.com",),
    "fedex": ("fedex.com",),
    "instagram": ("instagram.com",),
    "facebook": ("facebook.com",),
    "whatsapp": ("whatsapp.com",),
}


def hostname(url: str) -> str:
    url = re.sub(r"(?i)^hxxp", "http", url).replace("[.]", ".")
    try:
        return (urlsplit(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def host_matches(host: str, domain: str) -> bool:
    return host == domain or host.endswith("." + domain)


def registered_domain(host: str) -> str:
    """Best-effort registrable domain (no public suffix list needed for our purpose)."""
    parts = host.split(".")
    if len(parts) >= 3 and parts[-2] in ("co", "com", "org", "net", "gov", "ac", "edu") and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def extract_urls(text: str) -> list[str]:
    seen, out = set(), []
    for m in URL_RX.finditer(text):
        url = m.group(0).rstrip(".,;:!?]}")
        if url not in seen:
            seen.add(url)
            out.append(url)
    return out


def extract_emails(text: str) -> list[str]:
    return sorted({e.lower() for e in EMAIL_RX.findall(text)})


def defang(value: str) -> str:
    """Make a URL, email or domain unclickable: hxxps://evil[.]example/path."""
    if "://" in value:
        scheme, _, rest = value.partition("://")
        host, sep, tail = rest.partition("/")
        return f"{re.sub(r'(?i)^http', 'hxxp', scheme)}://{host.replace('.', '[.]')}{sep}{tail}"
    if "@" in value:
        user, _, domain = value.rpartition("@")
        return f"{user}@{domain.replace('.', '[.]')}"
    return value.replace(".", "[.]")


def defang_host(host: str) -> str:
    return host.replace(".", "[.]")


def url_findings(url: str) -> list[tuple[str, int, str]]:
    """Heuristics on a single URL: (id, weight, description)."""
    host = hostname(url)
    if not host:
        return []
    out = []
    try:
        ipaddress.ip_address(host.strip("[]"))
        out.append(("url-ip-host", 15, "Link points to a raw IP address instead of a domain"))
    except ValueError:
        pass
    if "xn--" in host:
        out.append(("url-punycode", 20, "Domain uses punycode (look-alike characters)"))
    rest = url.split("://", 1)[-1]
    if "@" in rest.split("/", 1)[0]:
        out.append(("url-at-sign", 20, "Link hides its real destination behind an @ sign"))
    if any(host_matches(host, d) for d in SHORTENERS):
        out.append(("url-shortener", 8, "Link uses a URL shortener that hides the destination"))
    if any(host_matches(host, d) for d in FREE_HOSTING):
        out.append(("free-hosting", 12, f"Hosted on a free site builder or tunnel ({registered_domain(host)})"))
    if host.endswith(RISKY_TLDS):
        out.append(("url-risky-tld", 6, f"Domain ends in a TLD often abused for phishing (.{host.rsplit('.', 1)[-1]})"))
    if host.count(".") >= 4:
        out.append(("url-deep-subdomain", 6, "Unusually long chain of subdomains"))
    reg = registered_domain(host)
    labels = re.split(r"[.-]", host)
    for brand, owned in BRANDS.items():
        token = brand.replace(" ", "")
        hit = any(label == token or (label.startswith(token) and label[len(token):].isdigit()) for label in labels)
        if hit and not any(host_matches(host, d) for d in owned):
            out.append(("url-brand-lookalike", 20, f"Domain contains '{brand}' but is not owned by {brand.title()} ({reg})"))
            break
    return out
