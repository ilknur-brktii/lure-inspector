"""Static analysis of suspicious HTML, SVG, email and URLs.

Nothing is executed, rendered or fetched. Files are read as text, parsed with
the standard library's HTML parser, and searched for the patterns phishing
kits use: credential forms, data sent to Telegram/Discord, layered
obfuscation, tricks to block analysis, and brand impersonation.
"""

from __future__ import annotations

import email
import re
from email import policy
from email.message import EmailMessage
from html.parser import HTMLParser
from pathlib import Path

from . import ioc
from .decode import decode_layers
from .models import Result, Signal

MAX_FILE = 10_000_000
MAX_DEPTH = 4
HTML_EXT = {".html", ".htm", ".shtml", ".xhtml", ".mht", ".mhtml", ".svg", ".hta"}
EMAIL_EXT = {".eml"}
RISKY_ATTACH = {".exe", ".scr", ".js", ".jse", ".vbs", ".vbe", ".wsf", ".hta", ".iso", ".img", ".vhd",
                ".lnk", ".bat", ".cmd", ".ps1", ".jar", ".msi", ".com", ".cpl", ".docm", ".xlsm",
                ".pptm", ".one", ".xll", ".appx"}
ARCHIVE_ATTACH = {".zip", ".rar", ".7z", ".gz", ".tar", ".cab", ".ace"}


class _Collector(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.forms: list[dict] = []
        self.inputs: list[dict] = []
        self.scripts: list[str] = []
        self.script_srcs: list[str] = []
        self.iframes: list[dict] = []
        self.metas: list[dict] = []
        self.links: list[tuple[str, str]] = []  # (href, visible text)
        self.title = ""
        self.text: list[str] = []
        self.handlers: list[str] = []
        self.has_svg_script = False
        self.has_foreign_object = False
        self._in: list[str] = []
        self._link: list | None = None
        self._script_buf: list[str] | None = None

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        self.handlers += [v for k, v in a.items() if k.startswith("on")]
        if tag == "form":
            self.forms.append(a)
        elif tag in ("input", "textarea"):
            self.inputs.append(a)
        elif tag == "script":
            if a.get("src"):
                self.script_srcs.append(a["src"])
            self._script_buf = []
            if "svg" in self._in:
                self.has_svg_script = True
        elif tag == "iframe":
            self.iframes.append(a)
        elif tag == "meta":
            self.metas.append(a)
        elif tag == "a" and a.get("href"):
            self._link = [a["href"], ""]
        elif tag == "foreignobject":
            self.has_foreign_object = True
        if tag not in ("input", "meta", "img", "br", "hr", "link"):
            self._in.append(tag)

    def handle_endtag(self, tag):
        if tag == "script" and self._script_buf is not None:
            self.scripts.append("".join(self._script_buf))
            self._script_buf = None
        if tag == "a" and self._link:
            self.links.append((self._link[0], self._link[1].strip()))
            self._link = None
        if tag in self._in:
            while self._in and self._in.pop() != tag:
                pass

    def handle_data(self, data):
        if self._script_buf is not None:
            self._script_buf.append(data)
            return
        if self._in and self._in[-1] == "title":
            self.title += data
        if self._in and self._in[-1] == "style":
            return
        if self._link is not None:
            self._link[1] += data
        if data.strip():
            self.text.append(data.strip())


# ------------------------------------------------------------------ JS / text patterns

OBFUSCATION = {
    "eval": re.compile(r"\beval\s*\("),
    "new Function": re.compile(r"\bnew\s+Function\s*\("),
    "atob": re.compile(r"\batob\s*\("),
    "unescape": re.compile(r"\b(unescape|decodeURIComponent)\s*\(\s*['\"]%"),
    "fromCharCode": re.compile(r"fromCharCode\s*\("),
    "document.write": re.compile(r"document\.write(ln)?\s*\("),
}
ANTI_ANALYSIS = [
    (re.compile(r"(contextmenu|oncontextmenu)[^;]{0,120}(preventDefault|return\s+false)", re.I | re.S),
     "Disables right-click"),
    (re.compile(r"(keyCode|which|key)\s*={2,3}\s*(123|['\"]F12['\"])"), "Blocks the F12 developer-tools key"),
    (re.compile(r"ctrlKey[^;]{0,80}(85|['\"]u['\"]|73|['\"]I['\"])", re.S), "Blocks view-source / inspect shortcuts"),
    (re.compile(r"setInterval\([^)]{0,80}debugger", re.S), "Debugger trap to freeze developer tools"),
    (re.compile(r"\bdebugger\s*;"), "Debugger statement to hamper analysis"),
]
SEND_RX = re.compile(r"(\bfetch\s*\(|XMLHttpRequest|\$\.(ajax|post)\s*\(|axios\.post|sendBeacon\s*\()")
PASSWORD_REF_RX = re.compile(r"(?i)(passw|pwd|passwd|\bpass\b)")
# Reading the URL and using it as an email within a short span of code.
PREFILL_RX = re.compile(
    r"(location\.hash|location\.search|URLSearchParams|location\.href\.split)"
    r"[^\n]{0,300}?(indexOf\(\s*['\"]@|includes\(\s*['\"]@|\bemail\b|\.value\s*=)",
    re.I,
)
FILE_EXT_TLDS = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "zip", "rar", "png", "jpg", "jpeg",
                 "gif", "svg", "html", "htm", "php", "txt", "csv", "js", "css", "mp4", "mp3", "exe"}
TELEGRAM_RX = re.compile(r"api\.telegram\.org/bot\d{5,}[:%]", re.I)
DISCORD_RX = re.compile(r"discord(app)?\.com/api/webhooks/\d+", re.I)
REDIRECT_JS_RX = re.compile(r"""(?:window\.|document\.|top\.)?location(?:\.href)?\s*=\s*["'](https?://[^"']+)""", re.I)
REFRESH_RX = re.compile(r"url\s*=\s*['\"]?(https?://[^'\" >]+)", re.I)
LOGIN_WORDS = re.compile(r"(?i)\b(sign in|log ?in|verify your|confirm your|password|session (has )?expired|"
                         r"re-?authenticate|view (the )?document|access (the )?file|unlock)\b")


class Analyzer:
    def __init__(self, target: str, kind: str) -> None:
        self.result = Result(target=target, kind=kind)
        self._urls: list[str] = []
        self._emails: set[str] = set()
        self._layers = 0

    def sig(self, id_: str, weight: int, title: str, detail: str, evidence: str = "", source: str = "") -> None:
        self.result.add(Signal(id_, weight, title, detail, _clip(evidence), source))

    # ---------------------------------------------------------------- HTML

    def html(self, text: str, source: str, depth: int = 0) -> None:
        if depth > MAX_DEPTH:
            self.result.notes.append(f"Stopped decoding at depth {MAX_DEPTH} in {source}.")
            return
        c = _Collector()
        try:
            c.feed(text)
            c.close()
        except Exception as exc:  # noqa: BLE001 - malformed HTML is normal in kits
            self.result.notes.append(f"HTML parser gave up part-way through {source}: {exc}")

        js = "\n".join(c.scripts + c.handlers)
        visible = " ".join(c.text)[:200_000]
        self._collect_iocs(text)

        # credential forms
        pw_inputs = [i for i in c.inputs if i.get("type", "").lower() == "password"
                     or re.search(r"(?i)pass", i.get("name", "") + i.get("id", ""))]
        email_inputs = [i for i in c.inputs if i.get("type", "").lower() == "email"
                        or re.search(r"(?i)(email|login|user)", i.get("name", "") + i.get("id", ""))]
        card_inputs = [i for i in c.inputs if re.search(r"(?i)(card|cvv|cvc|ccnum|expiry)", i.get("name", "") + i.get("id", ""))]
        if pw_inputs:
            self.sig("password-field", 30, "Asks for a password",
                     "The page contains a password box. A file or link you were sent should never ask you to log in.",
                     f"{len(pw_inputs)} password field(s)" + (f", {len(email_inputs)} email/user field(s)" if email_inputs else ""),
                     source)
        if card_inputs:
            self.sig("card-field", 30, "Asks for payment card details",
                     "The page has fields for a card number or security code.", source=source)
        for form in c.forms:
            action = form.get("action", "")
            host = ioc.hostname(action) if action.startswith(("http", "//")) else ""
            if action.startswith("//"):
                host = ioc.hostname("https:" + action)
            if host and host in ioc.EXFIL_HOSTS:
                self.sig("form-exfil", 35, "Form sends data to a messaging or form service",
                         ioc.EXFIL_HOSTS[host][1] + " instead of the real company's server.", ioc.defang(action), source)
            elif host:
                self.sig("form-external", 15, "Form submits to an outside server",
                         "Whatever is typed is sent to a different website.", ioc.defang(action), source)
            if action.lower().startswith("mailto:"):
                self.sig("form-mailto", 15, "Form emails its contents to someone", "", ioc.defang(action[7:]), source)

        self.script(js, source, has_password=bool(pw_inputs))

        # brand impersonation
        brand = _brand_in(c.title + " " + visible[:5000])
        if brand and (pw_inputs or LOGIN_WORDS.search(visible)):
            self.sig("brand-login", 20, f"Imitates a {brand.title()} sign-in or document page",
                     f"The page uses {brand.title()} branding and asks you to sign in or open a document, "
                     f"but it does not come from {brand.title()}.", c.title.strip(), source)
        elif LOGIN_WORDS.search(c.title):
            self.sig("login-wording", 5, "Uses sign-in or 'view document' wording", "", c.title.strip(), source)

        # redirects and frames
        for meta in c.metas:
            if meta.get("http-equiv", "").lower() == "refresh":
                m = REFRESH_RX.search(meta.get("content", ""))
                if m:
                    self.sig("meta-redirect", 10, "Automatically redirects to another site",
                             "Opening the file sends the browser elsewhere without a click.", ioc.defang(m.group(1)), source)
        for frame in c.iframes:
            src = frame.get("src", "")
            hidden = re.search(r"(?i)(display\s*:\s*none|visibility\s*:\s*hidden)", frame.get("style", "")) or \
                frame.get("width") in ("0", "1") or frame.get("height") in ("0", "1")
            if hidden:
                self.sig("hidden-iframe", 15, "Contains a hidden frame", "Invisible frames load content you cannot see.",
                         ioc.defang(src) if src else "", source)
            elif src.startswith(("http", "//")):
                self.sig("external-iframe", 8, "Embeds another website in a frame",
                         "The visible page may really be another site shown inside this one.", ioc.defang(src), source)
        if c.has_svg_script or (self.result.kind == "svg" and c.scripts):
            self.sig("svg-script", 25, "Image file (SVG) contains JavaScript",
                     "Normal images never need scripts. Script inside an SVG is a common way to smuggle a phishing page.",
                     source=source)
        if c.has_foreign_object and pw_inputs:
            self.sig("svg-foreign-form", 15, "SVG image embeds an HTML form", "", source=source)

        # deceptive links (text shows one domain, href goes to another)
        for href, label in c.links:
            shown = re.search(r"(?i)\b((?:[a-z0-9-]+\.)+[a-z]{2,})\b", label)
            real = ioc.hostname(href)
            shown_host = shown.group(1).lower() if shown else ""
            if shown_host.rsplit(".", 1)[-1] in FILE_EXT_TLDS:
                continue  # "report.pdf" is a file name, not a domain
            if shown_host and real and not ioc.host_matches(real, shown_host) \
                    and not ioc.host_matches(shown_host, real):
                self.sig("deceptive-link", 15, "Link text shows a different address than where it goes",
                         "", f"shows {ioc.defang(shown_host)}, opens {ioc.defang(real)}", source)
                break

        # hidden layers
        for method, layer in decode_layers(text + "\n" + js):
            self._layers += 1
            if self._layers > 40:
                break
            label = f"{source} → {method}"
            if re.search(r"(?i)<(html|form|input|script|iframe|body|div)\b", layer):
                self.sig("hidden-html", 15, "Hides HTML inside an encoded blob",
                         f"Part of the page is stored {method}-encoded and only assembled in the browser, "
                         "a typical trick to slip past email filters.", layer[:120], label)
                self.html(layer, label, depth + 1)
            else:
                self._collect_iocs(layer)
                self.script(layer, label, has_password=bool(pw_inputs))

    # ---------------------------------------------------------------- JavaScript / text

    def script(self, js: str, source: str, has_password: bool = False) -> None:
        if not js.strip():
            return
        if TELEGRAM_RX.search(js) or "api.telegram.org" in js:
            m = TELEGRAM_RX.search(js)
            self.sig("telegram-exfil", 40, "Sends data to a Telegram bot",
                     "This is the most common way phishing kits deliver stolen passwords to the attacker.",
                     _mask_token(m.group(0)) if m else "api[.]telegram[.]org", source)
        if DISCORD_RX.search(js):
            self.sig("discord-exfil", 40, "Sends data to a Discord webhook",
                     "Stolen data is posted straight into the attacker's Discord channel.",
                     "discord[.]com/api/webhooks/…", source)
        for host in ioc.GEO_HOSTS:
            if host in js:
                self.sig("geo-lookup", 15, "Looks up the visitor's IP address and location",
                         "Kits record the victim's IP and country together with the stolen password.", ioc.defang_host(host), source)
                break
        if SEND_RX.search(js) and (has_password or PASSWORD_REF_RX.search(js)):
            self.sig("js-send-password", 15, "Script sends typed passwords somewhere",
                     "JavaScript collects the password field and sends it in the background.", SEND_RX.search(js).group(0), source)
        used = [name for name, rx in OBFUSCATION.items() if rx.search(js)]
        if len(used) >= 2 or "eval" in used or "new Function" in used:
            self.sig("obfuscation", min(25, 8 * len(used)), "Uses code obfuscation",
                     "Legitimate pages rarely need to hide their code like this.", ", ".join(used), source)
        if len(js) > 2000:
            ratio = len(re.findall(r"\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}", js[:200_000])) / max(1, min(len(js), 200_000) / 4)
            if ratio > 0.3:
                self.sig("escape-heavy", 10, "Script is mostly escaped characters", "", source=source)
        tricks = [label for rx, label in ANTI_ANALYSIS if rx.search(js)]
        if tricks:
            self.sig("anti-analysis", 15, "Tries to stop you from inspecting it",
                     "Normal pages have no reason to block right-click or developer tools.", "; ".join(tricks), source)
        if PREFILL_RX.search(js):
            self.sig("victim-prefill", 15, "Fills in your email address from the link",
                     "The page reads your address from the URL so the fake login looks personalised. "
                     "This means the link was made for you specifically.", source=source)
        m = REDIRECT_JS_RX.search(js)
        if m:
            self.sig("js-redirect", 8, "Script redirects to another website", "", ioc.defang(m.group(1)), source)
        self._collect_iocs(js)

    # ---------------------------------------------------------------- email

    def eml(self, raw: bytes, source: str) -> None:
        msg: EmailMessage = email.message_from_bytes(raw, policy=policy.default)  # type: ignore[assignment]
        from_ = str(msg.get("From", ""))
        reply = str(msg.get("Reply-To", ""))
        subject = str(msg.get("Subject", ""))
        self.result.meta.update({"from": from_, "reply_to": reply, "subject": subject})
        from_dom = _addr_domain(from_)
        reply_dom = _addr_domain(reply)
        if reply_dom and from_dom and ioc.registered_domain(reply_dom) != ioc.registered_domain(from_dom):
            self.sig("reply-to-mismatch", 12, "Replies go to a different domain than the sender",
                     "Answering this email would reach someone other than the apparent sender.",
                     f"From {ioc.defang_host(from_dom)}, Reply-To {ioc.defang_host(reply_dom)}", source)
        display = re.sub(r"<[^>]*>", "", from_)
        brand = _brand_in(display)
        if brand and from_dom and not any(ioc.host_matches(from_dom, d) for d in ioc.BRANDS[brand]):
            self.sig("sender-spoof", 20, f"Sender name says {brand.title()} but the address does not",
                     "", f"{display.strip()} <…@{ioc.defang_host(from_dom)}>", source)
        auth = " ".join(str(h) for h in msg.get_all("Authentication-Results", []))
        fails = sorted({m.group(1).upper() for m in re.finditer(r"\b(spf|dkim|dmarc)=(fail|softfail)", auth, re.I)})
        if fails:
            self.sig("auth-fail", 15, f"Email failed sender checks ({', '.join(fails)})",
                     "The receiving server could not confirm the email really came from the claimed domain.", auth[:160], source)
        if LOGIN_WORDS.search(subject) or re.search(r"(?i)(urgent|suspend|invoice|payment|overdue|final notice)", subject):
            self.sig("urgent-subject", 5, "Subject uses pressure or login wording", "", subject, source)

        for part in msg.walk():
            if part.is_multipart():
                continue
            name = part.get_filename() or ""
            ext = Path(name).suffix.lower()
            ctype = part.get_content_type()
            payload = part.get_payload(decode=True) or b""
            label = f"{source} → {name or ctype}"
            if name:
                self.result.meta.setdefault("attachments", []).append(name)
            if ext in RISKY_ATTACH:
                self.sig("risky-attachment", 40, f"Dangerous attachment type ({ext})",
                         "This kind of file can run code on your computer when opened.", name, source)
            elif ext in ARCHIVE_ATTACH:
                self.sig("archive-attachment", 8, "Attachment is an archive",
                         "Archives are used to hide dangerous files from email scanners.", name, source)
            if ext in HTML_EXT or (name and ctype == "text/html"):
                self.sig("html-attachment", 15, "HTML file attached",
                         "Real invoices and documents are almost never sent as .html files. Opening one shows a "
                         "web page from your own computer, which avoids link scanners.", name, source)
            if ctype in ("text/html", "image/svg+xml") or ext in HTML_EXT:
                self.html(payload.decode(part.get_content_charset() or "utf-8", errors="replace"), label)
            elif ctype == "text/plain":
                self._collect_iocs(payload.decode(part.get_content_charset() or "utf-8", errors="replace"))

    # ---------------------------------------------------------------- URLs

    def url(self, url: str, source: str) -> None:
        for id_, weight, title in ioc.url_findings(url):
            self.sig(id_, weight, title, "", ioc.defang(url), source)
        self._urls.append(url)

    def _collect_iocs(self, text: str) -> None:
        for u in ioc.extract_urls(text[:2_000_000]):
            if u not in self._urls:
                self._urls.append(u)
        self._emails.update(ioc.extract_emails(text[:2_000_000]))

    def finish(self) -> Result:
        benign = ("www.w3.org", "schemas.xmlsoap.org", "schemas.microsoft.com", "purl.org", "ns.adobe.com")
        urls = [u for u in self._urls if ioc.hostname(u) not in benign][:200]
        for u in urls:
            for id_, weight, title in ioc.url_findings(u):
                self.sig(id_, weight, title, "", ioc.defang(u), "links")
        domains = sorted({ioc.hostname(u) for u in urls if ioc.hostname(u)})
        self.result.iocs = {
            "urls": [ioc.defang(u) for u in urls],
            "domains": [ioc.defang_host(d) for d in domains],
            "emails": [ioc.defang(e) for e in sorted(self._emails)][:100],
        }
        return self.result


# ------------------------------------------------------------------ helpers


def _clip(text: str, n: int = 160) -> str:
    text = re.sub(r"\s+", " ", text or "").strip()
    return text if len(text) <= n else text[: n - 1] + "…"


def _mask_token(text: str) -> str:
    return ioc.defang(re.sub(r"(bot\d{3})\d+[:%]\S*", r"\1…", text))


def _addr_domain(header: str) -> str:
    m = re.search(r"@([A-Za-z0-9.-]+)", header or "")
    return m.group(1).lower().rstrip(".") if m else ""


def _brand_in(text: str) -> str | None:
    low = text.lower()
    for brand in ioc.BRANDS:
        if re.search(r"\b" + re.escape(brand) + r"\b", low):
            return brand
    return None


# ------------------------------------------------------------------ entry points


def detect_kind(path: Path, head: bytes) -> str:
    ext = path.suffix.lower()
    if ext in EMAIL_EXT or re.match(rb"(?i)^(received|return-path|from|delivered-to|mime-version):", head):
        return "email"
    if ext == ".svg" or b"<svg" in head[:2000].lower():
        return "svg"
    return "html"


def analyze_file(path: str | Path) -> Result:
    path = Path(path)
    size = path.stat().st_size
    with path.open("rb") as fh:
        raw = fh.read(MAX_FILE)
    kind = detect_kind(path, raw[:4096])
    a = Analyzer(path.name, kind)
    if size > MAX_FILE:
        a.result.notes.append(f"Only the first {MAX_FILE // 1_000_000} MB of the file were analysed.")
    if kind == "email":
        a.eml(raw, path.name)
    else:
        a.html(raw.decode("utf-8", errors="replace"), path.name)
    a.result.meta["bytes"] = size
    return a.finish()


def analyze_url(url: str) -> Result:
    """Judge a link by its address alone. The link is never opened."""
    a = Analyzer(ioc.defang(url), "url")
    a.url(url, "url")
    a.result.notes.append("Only the address was analysed; the link was not opened.")
    return a.finish()


def analyze_text(text: str, name: str = "input") -> Result:
    a = Analyzer(name, "html")
    a.html(text, name)
    return a.finish()
