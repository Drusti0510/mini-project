from datetime import datetime, timezone

import pytest

from rca.models import Hypothesis, LogEntry


def test_log_entry_defaults():
    e = LogEntry(ts=datetime(2025, 3, 14, tzinfo=timezone.utc), level="INFO", message="hi")
    assert e.service == "unknown" and e.trace is None


def test_confidence_bounds():
    with pytest.raises(ValueError):
        Hypothesis(title="x", confidence=1.5)
