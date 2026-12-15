"""Input loaders for logs, commits, past incidents and incident metadata (Member 4)."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Optional, Union


def load_text(source: Union[str, Path]) -> str:
    """Read a file only when given a Path. A str is ALWAYS treated as raw text,
    so an API caller cannot make the server read arbitrary files."""
    if isinstance(source, Path):
        return source.read_text(encoding="utf-8")
    return source


def load_json_source(source: Optional[Union[str, Path, list, dict]]) -> Optional[Union[list, dict]]:
    """Parse JSON from a file path, raw JSON string, or already-decoded list/dict."""
    if source is None:
        return None
    if isinstance(source, (list, dict)):
        return source
    if isinstance(source, Path):
        return json.loads(source.read_text(encoding="utf-8"))
    stripped = source.strip()
    if not stripped:
        return None
    if stripped.startswith(("[", "{")):
        return json.loads(stripped)
    return json.loads(Path(stripped).read_text(encoding="utf-8"))
