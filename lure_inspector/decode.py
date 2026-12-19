"""Peel back common obfuscation layers without running any code.

Phishing kits hide their real HTML inside base64 blobs, percent-encoding,
hex/unicode escapes and String.fromCharCode lists. Each decoder here only
transforms text; nothing is ever evaluated.
"""

from __future__ import annotations

import base64
import binascii
import re
from urllib.parse import unquote

MAX_LAYER = 2_000_000
MIN_B64 = 80

B64_RX = re.compile(rf"[A-Za-z0-9+/]{{{MIN_B64},}}={{0,2}}")
ATOB_RX = re.compile(r"""atob\(\s*["'`]([A-Za-z0-9+/=\s]{8,})["'`]\s*\)""")
PERCENT_RX = re.compile(r"(?:%[0-9A-Fa-f]{2}){12,}")
HEX_RX = re.compile(r"(?:\\x[0-9A-Fa-f]{2}){12,}")
UNI_RX = re.compile(r"(?:\\u[0-9A-Fa-f]{4}){12,}")
CHARCODE_RX = re.compile(r"fromCharCode\(\s*((?:\d{1,6}\s*,\s*){8,}\d{1,6})\s*\)")


def _printable(text: str) -> bool:
    if not text:
        return False
    good = sum(ch.isprintable() or ch in "\r\n\t" for ch in text[:4000])
    return good / min(len(text), 4000) > 0.95


def _b64(blob: str) -> str | None:
    blob = re.sub(r"\s+", "", blob)
    if len(blob) > MAX_LAYER:
        return None
    try:
        raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True)
    except (binascii.Error, ValueError):
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return text if _printable(text) else None


def decode_layers(text: str) -> list[tuple[str, str]]:
    """Return (method, decoded_text) for every hidden layer found one level down."""
    out: list[tuple[str, str]] = []
    seen: set[str] = set()

    def keep(method: str, decoded: str | None) -> None:
        if decoded and len(decoded) >= 8 and decoded not in seen and decoded != text:
            seen.add(decoded)
            out.append((method, decoded[:MAX_LAYER]))

    for m in ATOB_RX.finditer(text):
        keep("atob()", _b64(m.group(1)))
    for m in B64_RX.finditer(text):
        keep("base64", _b64(m.group(0)))
    for m in PERCENT_RX.finditer(text):
        keep("percent-encoding", unquote(m.group(0)))
    for m in HEX_RX.finditer(text):
        keep("hex escapes", bytes.fromhex(m.group(0).replace("\\x", "")).decode("latin-1"))
    for m in UNI_RX.finditer(text):
        keep("unicode escapes", "".join(chr(int(h, 16)) for h in re.findall(r"[0-9A-Fa-f]{4}", m.group(0))))
    for m in CHARCODE_RX.finditer(text):
        try:
            keep("fromCharCode", "".join(chr(int(n)) for n in re.findall(r"\d+", m.group(1))))
        except (ValueError, OverflowError):
            continue
    return out
