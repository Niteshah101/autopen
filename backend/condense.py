"""Shrinks command output before Claude reads it.

Everything in a chat is sent again with each later step, so one raw web page is paid
for many times. condense() keeps what a tester needs and drops page layout, styling and
progress lines. The full output stays on disk, and lookup() searches it for Claude.

When it is unclear whether something matters, keep it: unknown tags, event handlers,
comments, scripts and escaped characters all pass through unchanged.
"""
import re
from html.parser import HTMLParser

from .config import MAX_TOOL_OUTPUT_CHARS

LOOKUP_CHARS = 3000

_NOISE_HEADERS = frozenset(
    """date expires age etag last-modified accept-ranges connection keep-alive alt-svc
    report-to nel p3p cf-ray""".split()
)
_NOISE_LINES = re.compile(
    r"\s*(Progress: \d+ / \d+.*|Starting Nmap .*|Service detection performed\. .*|SF[:\-].*)"
)
_HTML = re.compile(r"\s*(<!--.*?-->\s*)*<(!doctype html|html|head|body)\b", re.I | re.S)

# Tags that only arrange or style text. Any other tag is shown as written.
_LAYOUT = frozenset(
    """html head body div span section article header footer main nav aside p br hr h1 h2 h3 h4 h5 h6
    ul ol li dl dt dd table thead tbody tfoot tr td th strong em small label center figure
    figcaption link title pre code picture source""".split()
)
_INLINE = frozenset("a span strong em small label code td th b i u".split())
_HIDDEN = ("style", "svg")


class _Page(HTMLParser):
    def __init__(self):
        # Keep &lt; as written: whether a page escapes input is exactly what a tester checks.
        super().__init__(convert_charrefs=False)
        self.out: list[str] = []
        self.hidden: list[str] = []  # open <style> or <svg> tags

    def handle_starttag(self, tag, attrs):
        raw = " ".join(self.get_starttag_text().split())
        values = dict(attrs)
        active = any(name.startswith(("on", "data-")) for name in values)
        if tag in _HIDDEN and not raw.endswith("/>"):
            self.hidden.append(tag)
        if self.hidden or tag in _HIDDEN:
            if active or tag == "script":
                self.out.append(f"\n{raw}")
            return
        if tag not in _INLINE:
            self.out.append("\n")
        if active:
            self.out.append(raw)
        elif tag == "a":
            self.out.append(f" <a href={values.get('href')}>")
        elif tag == "img" and re.fullmatch(r"[\w./:-]+", values.get("src") or ""):
            pass  # a static picture; one with a query string is kept
        elif tag not in _LAYOUT:
            self.out.append(raw)

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)

    def handle_endtag(self, tag):
        if self.hidden:
            if tag == self.hidden[-1]:
                self.hidden.pop()
        elif tag in ("form", "script"):
            self.out.append(f"</{tag}>\n")
        elif tag not in _INLINE:
            self.out.append("\n")
        else:
            self.out.append(" ")

    def handle_data(self, data):
        if not self.hidden:
            self.out.append(data)

    def handle_entityref(self, name):
        self.handle_data(" " if name == "nbsp" else f"&{name};")

    def handle_charref(self, name):
        self.handle_data(f"&#{name};")

    def handle_comment(self, data):
        self.out.append(f"\n<!--{data}-->\n")


def _html(text: str) -> str:
    page = _Page()
    page.feed(text)
    page.close()
    if page.hidden:  # a tag that never closes would hide the rest of the page
        return text
    return "\n".join(" ".join(line.split()) for line in "".join(page.out).splitlines() if line.strip())


def _split_headers(output: str) -> tuple[list[str], str]:
    """Separate the headers that curl -i prints, also for several responses in a row."""
    headers = []
    while re.match(r"HTTP/[\d.]+ \d{3}", output):
        head, _, output = output.replace("\r\n", "\n").partition("\n\n")
        headers += [h for h in head.splitlines() if h.partition(":")[0].lower() not in _NOISE_HEADERS]
    return headers, output


def condense(output: str) -> str:
    headers, body = _split_headers(output)
    if _HTML.match(body):
        body = _html(body)
    lines = []
    repeats = 0
    for line in [*headers, *([""] if headers else []), *body.split("\n")]:
        line = line.rstrip().rpartition("\r")[2]  # progress bars overwrite their own line
        if _NOISE_LINES.fullmatch(line) or (not line and (not lines or not lines[-1])):
            continue
        if lines and line and line == lines[-1]:
            repeats += 1
            continue
        if repeats:
            lines.append(f"[previous line repeated {repeats} more times]")
            repeats = 0
        lines.append(line)
    if repeats:
        lines.append(f"[previous line repeated {repeats} more times]")
    return "\n".join(lines).strip()


def shorten(text: str) -> str:
    """Keep the start and the end, where tools print findings and summaries."""
    if len(text) <= MAX_TOOL_OUTPUT_CHARS:
        return text
    head = MAX_TOOL_OUTPUT_CHARS * 2 // 3
    tail = MAX_TOOL_OUTPUT_CHARS - head
    return f"{text[:head]}\n[... {len(text) - head - tail} characters left out ...]\n{text[-tail:]}"


def lookup(output: str, find: list[str], from_line: int) -> str:
    """Numbered lines of the full output: those containing any of the texts, or a range."""
    lines = output.splitlines()
    terms = [t.lower() for t in find if t]
    shown, size = [], 0
    for number, line in enumerate(lines, 1):
        if number < from_line:
            continue
        start = 0
        if terms:
            hits = [at for at in (line.lower().find(t) for t in terms) if at >= 0]
            if not hits:
                continue
            start = max(0, min(hits) - 150)
        width = 500 if terms else LOOKUP_CHARS
        piece = line[start:start + width]
        entry = f"{number}: {'…' if start else ''}{piece}{'…' if start + width < len(line) else ''}"
        if shown and size + len(entry) > LOOKUP_CHARS:
            shown.append(f"[more from line {number}; the output has {len(lines)} lines]")
            break
        shown.append(entry)
        size += len(entry) + 1
    if shown:
        return "\n".join(shown)
    return f"No match. The output has {len(lines)} lines." if terms else f"Nothing there. The output has {len(lines)} lines."
