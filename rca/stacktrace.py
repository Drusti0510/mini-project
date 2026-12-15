"""Stack-trace parsing (Python, Java, Node.js, Go) and application-frame selection.

Ordering convention: every function returns frames INNERMOST FIRST, i.e. the
frame where the exception was raised comes first. (Python prints oldest call
first; Java, Node.js, and Go print newest first, so Python is reversed to match.)
"""
from __future__ import annotations

import re
from collections import Counter
from typing import Iterable, Optional, Sequence

from .models import Frame

_PY_FRAME = re.compile(
    r'^\s*File "(?P<file>[^"]+)", line (?P<line>\d+), in (?P<func>.+?)\s*$'
)
_JAVA_FRAME = re.compile(
    r"^\s*at\s+(?P<func>[\w$.<>/\-]+)\((?P<file>[^():]+?)(?::(?P<line>\d+))?\)\s*$"
)
_NODE_NAMED_FRAME = re.compile(
    r"^\s*at\s+(?:async\s+)?(?P<func>[^\s(]+(?:\s+[^\s(]+)?)\s+\((?P<file>.+?):(?P<line>\d+)(?::\d+)?\)\s*$"
)
_NODE_ANON_FRAME = re.compile(
    r"^\s*at\s+(?:async\s+)?(?P<file>(?:node:|file:///|/|\\|[A-Za-z]:\\|[^()\s]+?\.(?:[cm]?js|[cm]?ts|jsx|tsx))[^()\s]*?):(?P<line>\d+)(?::\d+)?\s*$"
)
_GO_FUNC_LINE = re.compile(r"^\s*(?P<func>[\w./*()\[\]\-]+)\(.*\)\s*$")
_GO_FILE_LINE = re.compile(r"^\s+(?P<file>.+?\.go):(?P<line>\d+)(?:\s+\+0x[0-9a-fA-F]+)?\s*$")
_PY_TB_START = re.compile(r"^\s*Traceback \(most recent call last\):")

# Heuristics for "this is not our code"
_PY_LIB_MARKERS = ("site-packages", "dist-packages", "/lib/python", "\\lib\\python")
_PY_LIB_PREFIXES = ("sqlalchemy/", "urllib3/", "gunicorn/")  # relative library paths
_NODE_LIB_MARKERS = ("node_modules/", "node_modules\\", "node:internal/", "internal/")
_GO_LIB_MARKERS = ("/go/src/", "\\go\\src\\", "/pkg/mod/", "\\pkg\\mod\\", "/vendor/", "\\vendor\\")
_GO_STDLIB_PREFIXES = (
    "runtime.", "net/http.", "database/sql.", "syscall.", "os.", "io.",
    "reflect.", "encoding/", "context.", "sync.",
)
_JAVA_LIB_PREFIXES = (
    "java.", "javax.", "jdk.", "sun.", "com.sun.", "org.springframework.",
    "org.hibernate.", "org.apache.", "com.zaxxer.", "io.netty.", "org.eclipse.",
    "org.jboss.", "kotlin.", "scala.",
)


def parse_stacktrace(trace_text: str) -> list[Frame]:
    """Parse Python or Java stack-trace text into Frames, innermost first.

    Never raises on junk input; unrecognised lines are ignored.
    """
    if not trace_text:
        return []

    lines = trace_text.splitlines()

    # --- Python: split into Traceback blocks (chained exceptions) ---------
    py_blocks: list[list[Frame]] = []
    current: Optional[list[Frame]] = None
    for ln in lines:
        if _PY_TB_START.match(ln):
            current = []
            py_blocks.append(current)
            continue
        m = _PY_FRAME.match(ln)
        if m:
            if current is None:  # frames without a "Traceback" header
                current = []
                py_blocks.append(current)
            current.append(Frame(m["file"], int(m["line"]), m["func"]))

    frames: list[Frame] = []
    # last block = the final raised exception -> innermost-first overall
    for block in reversed(py_blocks):
        frames.extend(reversed(block))

    # --- Java / Node.js: already newest-first -----------------------------
    for ln in lines:
        m_node = _NODE_NAMED_FRAME.match(ln)
        if m_node:
            frames.append(Frame(m_node["file"].strip(), int(m_node["line"]), m_node["func"].strip()))
            continue
        m_anon = _NODE_ANON_FRAME.match(ln)
        if m_anon:
            frames.append(Frame(m_anon["file"].strip(), int(m_anon["line"]), "<anonymous>"))
            continue
        m_java = _JAVA_FRAME.match(ln)
        if m_java:
            func = m_java["func"].split("/")[-1]  # drop "java.base/" module prefix
            frames.append(Frame(m_java["file"].strip(), int(m_java["line"] or 0), func))

    # --- Go: pairs of (func line, indented file.go:line) newest-first -----
    for idx, ln in enumerate(lines):
        m_go_file = _GO_FILE_LINE.match(ln)
        if not m_go_file:
            continue
        func_name = ""
        if idx > 0:
            m_go_fn = _GO_FUNC_LINE.match(lines[idx - 1])
            if m_go_fn:
                func_name = m_go_fn["func"].strip()
        frames.append(Frame(m_go_file["file"].strip(), int(m_go_file["line"]), func_name))

    return frames


def is_library_frame(frame: Frame, app_prefixes: Optional[Sequence[str]] = None) -> bool:
    """True if the frame looks like framework / third-party / stdlib code.

    If `app_prefixes` is given (e.g. ("/app/", "com.acme.payments")), a frame is
    application code only when its file or function starts with / contains one
    of them. Otherwise built-in heuristics are used.
    """
    if app_prefixes:
        return not any(
            frame.file.startswith(p) or frame.func.startswith(p) or p in frame.file
            for p in app_prefixes
        )
    f = frame.file
    norm = f.replace("\\", "/")
    if f.startswith("<") or any(mk in norm or mk in f for mk in _PY_LIB_MARKERS):
        return True
    if f.startswith(_PY_LIB_PREFIXES) or frame.func.startswith(_JAVA_LIB_PREFIXES):
        return True
    if f.startswith("node:") or any(mk in norm or mk in f for mk in _NODE_LIB_MARKERS):
        return True
    if any(mk in norm or mk in f for mk in _GO_LIB_MARKERS) or frame.func.startswith(_GO_STDLIB_PREFIXES):
        return True
    return False


def application_frames(
    frames: Iterable[Frame], app_prefixes: Optional[Sequence[str]] = None
) -> list[Frame]:
    """Frames that are application code, order preserved (innermost first)."""
    return [fr for fr in frames if not is_library_frame(fr, app_prefixes)]


def innermost_application_frame(
    frames: Iterable[Frame], app_prefixes: Optional[Sequence[str]] = None
) -> Optional[Frame]:
    """The innermost frame that belongs to application code, or None."""
    app = application_frames(frames, app_prefixes)
    return app[0] if app else None


def find_top_failing_frames(
    entries: Iterable,
    top_n: int = 3,
    app_prefixes: Optional[Sequence[str]] = None,
) -> list[tuple[Frame, int]]:
    """Top `top_n` most common innermost application frames across ALL ERROR traces."""
    counts: Counter = Counter()
    by_key: dict = {}
    for e in entries:
        if getattr(e, "level", None) != "ERROR" or not getattr(e, "trace", None):
            continue
        fr = innermost_application_frame(parse_stacktrace(e.trace), app_prefixes)
        if fr is None:
            continue
        key = (fr.file, fr.line, fr.func)
        counts[key] += 1
        by_key.setdefault(key, fr)
    return [(by_key[k], n) for k, n in counts.most_common(top_n)]


def find_failing_frame(
    entries: Iterable, app_prefixes: Optional[Sequence[str]] = None
) -> Optional[Frame]:
    """Most common innermost application frame across ERROR entries with traces.

    `entries` are LogEntry objects. Returns None if no usable trace exists.
    """
    top = find_top_failing_frames(entries, top_n=1, app_prefixes=app_prefixes)
    return top[0][0] if top else None


_EXC_LINE = re.compile(
    r"^(?:Caused by:\s*)?(?P<type>[\w.$]+(?:Error|Exception|Timeout\w*)|panic)(?::\s*(?P<msg>.*))?$"
)


def parse_exception(trace_text: str) -> tuple[str, str]:
    """(exception type, message). Python names it last; Java/Node/Go first. ("", "") if absent."""
    if not trace_text:
        return "", ""
    found = [m for m in (_EXC_LINE.match(ln.rstrip()) for ln in trace_text.splitlines()) if m]
    if not found:
        return "", ""
    m = found[-1] if "Traceback (most recent call last):" in trace_text else found[0]
    return m["type"], m["msg"] or ""
