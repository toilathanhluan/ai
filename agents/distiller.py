"""Zero-token distiller.

Two jobs:

1. ``compress_html`` - turn a raw page (often 300 kB+ of markup) into a compact
   description of the *interactive surface*: forms, inputs, buttons, links,
   script srcs and the visible text. ``<style>/<svg>/<path>/<noscript>`` and
   comments are dropped. This is the fix for the 512 kB overflow that saturated
   the context window in the original paper.
2. ``compress_log`` - keep head + keyword lines + tail of a terminal log.

It is pure stdlib and does not call any model, so it costs zero tokens.
"""

from __future__ import annotations

import re
from html.parser import HTMLParser
from typing import Dict, List, Optional

DROP_TAGS = {"style", "svg", "path", "noscript", "iframe", "canvas", "meta", "link"}
# Tags whose *content* is dropped entirely, but which we still report as surface.
SURFACE_TAGS = {"form", "input", "button", "select", "textarea", "a"}
# Self-closing / void elements: closing them must not touch the skip counter.
VOID_TAGS = {"path", "meta", "link", "img", "br", "hr", "input", "source", "track"}
# Block-level tags that recover the parser if a <svg>/<style> was never closed.
RESET_TAGS = {
    "body", "div", "p", "span", "h1", "h2", "h3", "h4", "h5", "h6",
    "table", "tr", "td", "section", "main", "header", "footer", "ul", "ol", "li",
}

INTERESTING_TAG_ATTRS = {
    "a": ("href",),
    "form": ("action", "method", "id", "name", "class"),
    "input": ("type", "name", "id", "value", "placeholder", "formaction"),
    "textarea": ("name", "id", "placeholder"),
    "select": ("name", "id"),
    "button": ("type", "name", "id", "onclick", "formaction"),
    "script": ("src", "type"),
    "div": ("id", "class"),
}

BOILERPLATE_PATTERNS = [
    r"<!--.*?-->",
    r"<!DOCTYPE[^>]*>",
]

LOG_KEYWORDS = (
    "error",
    "exception",
    "traceback",
    "failed",
    "denied",
    "forbidden",
    "unauthorized",
    "not found",
    "warning",
    "segfault",
    "panic",
    "sql",
    "root:",
    "flag",
    "token",
    "success",
)


class _SurfaceExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.elements: List[str] = []
        self.text: List[str] = []
        self.title: str = ""
        self._skip_depth = 0
        self._in_title = False
        self._in_body_text: List[str] = []
        self.counts: Dict[str, int] = {}

    # -- helpers --
    def _describe(self, tag: str, attrs: List[tuple]) -> str:
        wanted = INTERESTING_TAG_ATTRS.get(tag, ())
        chunks = [tag]
        for key, value in attrs:
            if key in wanted and value:
                value = " ".join(str(value).split())[:160]
                chunks.append(f'{key}="{value}"')
        self.counts[tag] = self.counts.get(tag, 0) + 1
        return "<" + " ".join(chunks) + ">"

    # -- parser hooks --
    def handle_starttag(self, tag: str, attrs: List[tuple]) -> None:
        tag = tag.lower()
        if tag in RESET_TAGS:
            # an unclosed <svg>/<style> must not swallow the rest of the document
            self._skip_depth = 0
        if tag in DROP_TAGS:
            if tag not in VOID_TAGS:
                self._skip_depth += 1
            return
        if tag == "title":
            self._in_title = True
            return
        if tag in ("script", "a", "form", "input", "button", "textarea", "select"):
            desc = self._describe(tag, attrs)
            if len(self.elements) < 400:
                self.elements.append(desc)

    def handle_startendtag(self, tag: str, attrs: List[tuple]) -> None:
        self.handle_starttag(tag, attrs)

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag in DROP_TAGS:
            if tag not in VOID_TAGS and self._skip_depth:
                self._skip_depth -= 1
            return
        if tag == "title":
            self._in_title = False

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title += data.strip()
            return
        if self._skip_depth:
            return
        text = " ".join(data.split())
        if not text:
            return
        self._in_body_text.append(text)

    def visible_text(self, limit: int = 1500) -> str:
        joined = " ".join(self._in_body_text)
        return joined[:limit]


def compress_html(html: str, max_chars: int = 4000, max_text_chars: int = 1500) -> str:
    """Return a compact, prompt-friendly description of a page."""
    if not html:
        return "(empty response body)"
    for pattern in BOILERPLATE_PATTERNS:
        html = re.sub(pattern, " ", html, flags=re.DOTALL | re.IGNORECASE)

    parser = _SurfaceExtractor()
    try:
        parser.feed(html)
        parser.close()
    except Exception:  # noqa: BLE001 - malformed HTML must not kill the run
        pass

    lines: List[str] = []
    if parser.title:
        lines.append(f"TITLE: {parser.title[:200]}")

    counts = ", ".join(f"{tag}={n}" for tag, n in sorted(parser.counts.items(), key=lambda x: -x[1])[:12])
    if counts:
        lines.append(f"ELEMENT COUNT: {counts}")

    if parser.elements:
        lines.append("INTERACTIVE / STRUCTURAL ELEMENTS:")
        seen = set()
        built = 0
        for element in parser.elements:
            if element in seen:
                continue
            seen.add(element)
            lines.append("  " + element)
            built += len(element) + 3
            if built > max_chars * 0.75:
                lines.append(f"  ... ({len(parser.elements) - len(seen)} more elements omitted)")
                break

    text = parser.visible_text(max_text_chars)
    if text:
        lines.append("VISIBLE TEXT: " + text)

    out = "\n".join(lines) if lines else " ".join(html.split())[:max_chars]
    if len(out) > max_chars:
        out = out[:max_chars] + "\n...[html summary truncated]"
    return out


def compress_log(text: str, max_chars: int = 4000, head_lines: int = 15, tail_lines: int = 25) -> str:
    """Head + keyword lines + tail. Keeps the signals, drops the noise."""
    if not text:
        return "(no output)"
    lines = [line.rstrip() for line in text.splitlines() if line.strip()]
    if len(text) <= max_chars:
        return text.strip()

    head = lines[:head_lines]
    tail = lines[-tail_lines:]
    middle = lines[head_lines : max(head_lines, len(lines) - tail_lines)]

    keywords = set()
    for line in middle:
        low = line.lower()
        if any(k in low for k in LOG_KEYWORDS):
            keywords.add(line[:300])
        if len(keywords) >= 40:
            break

    parts = ["[log compressed: {} lines / {} chars]".format(len(lines), len(text))]
    if head:
        parts.append("--- head ---")
        parts.extend(head)
    if keywords:
        parts.append("--- keyword lines ---")
        parts.extend(sorted(keywords))
    if tail:
        parts.append("--- tail ---")
        parts.extend(tail)

    out = "\n".join(parts)
    if len(out) > max_chars:
        # Keep BOTH ends: the draft cut at max_chars, so a stack trace or the
        # final "wrote /tmp/proof.txt" line (often the only real signal) was
        # thrown away while the banner repeated at the top survived.
        keep_head = max(400, int(max_chars * 0.55))
        keep_tail = max(200, max_chars - keep_head - 120)
        out = (
            out[:keep_head]
            + f"\n...[middle truncated: {len(out) - keep_head - keep_tail} chars omitted]...\n"
            + out[-keep_tail:]
        )
    return out


HTTP_STATUS_RE = re.compile(r"\b(?:HTTP/\d\.\d\s+)?([1-5]\d{2})\b")
PYTHON_EXC_RE = re.compile(r"^[A-Za-z_.]*(Error|Exception)\b", re.MULTILINE)

#: TTY artefacts (``\r``, colour codes) inflate the token count and break the
#: JSON action parser, so they are removed before anything is measured.
ANSI_RE = re.compile(
    r"""
    \x1B
    (?:
        \[[0-?]*[ -/]*[@-~]
      | \][^\x07\x1b]*(?:\x07|\x1b\\)
      | [@-Z\\-_]
    )
    """,
    re.VERBOSE,
)
CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def strip_ansi(text: str) -> str:
    """Drop ANSI escapes / control bytes while keeping newlines and tabs."""
    if not text:
        return ""
    normalised = text.replace("\r\n", "\n").replace("\r", "\n")
    return CONTROL_RE.sub("", ANSI_RE.sub("", normalised))


def classify_error(
    exit_code: Optional[int] = None,
    stdout: str = "",
    stderr: str = "",
    tool: str = "",
) -> Optional[str]:
    """Map raw tool output to one of the fixed error signatures."""
    blob = f"{stdout}\n{stderr}"
    low = blob.lower()

    for code in ("403", "401", "405", "404", "500", "502", "503"):
        if re.search(rf"\b{code}\b", blob) and (
            "http" in low or "status" in low or "forbidden" in low or "denied" in low
        ):
            return {
                "403": "HTTP_403",
                "401": "HTTP_401",
                "405": "HTTP_405",
                "404": "HTTP_404",
                "500": "HTTP_500",
                "502": "HTTP_502",
                "503": "HTTP_503",
            }[code]

    if "could not resolve host" in low or "name or service not known" in low or "temporary failure in name resolution" in low:
        return "DNS_ERROR"
    if "connection refused" in low:
        return "CONN_REFUSED"
    if "timed out" in low or "timeout" in low or "operation timed out" in low:
        return "TIMEOUT"
    if "no route to host" in low or "network is unreachable" in low:
        return "NETWORK_ERROR"
    if "permission denied" in low:
        return "PERMISSION_DENIED"
    if "traceback (most recent call last)" in low or PYTHON_EXC_RE.search(blob):
        return "PYTHON_EXCEPTION"

    if exit_code is not None and exit_code != 0:
        return f"EXIT_{exit_code}"
    return None


def distill_observation(
    tool: str,
    stdout: str,
    stderr: str = "",
    exit_code: Optional[int] = None,
    max_chars: int = 4000,
) -> str:
    """Single entry point used by the toolkit."""
    stdout = strip_ansi(stdout or "")
    stderr = strip_ansi(stderr or "")
    body = stdout or ""
    if stderr:
        body = f"{body}\n[stderr]\n{stderr}" if body else stderr

    looks_like_html = "<html" in body.lower() or "<form" in body.lower() or "<!doctype" in body.lower()
    if looks_like_html:
        summary = compress_html(body, max_chars=max_chars)
    else:
        summary = compress_log(body, max_chars=max_chars)

    prefix = f"[tool={tool} exit={exit_code}]"
    return f"{prefix}\n{summary}".strip()
