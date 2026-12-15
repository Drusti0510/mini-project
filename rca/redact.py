"""Redacts private and sensitive data before text is sent to an AI model (Part 5).

Masks: emails, passwords, API/auth tokens, payment card numbers (with Luhn and
order-number guards), and IPv4/IPv6 addresses. Returns redacted text and counts.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")

_BEARER_RE = re.compile(r"\bBearer\s+[A-Za-z0-9\-._~+/]{8,}=*", re.IGNORECASE)
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_PREFIX_TOKEN_RE = re.compile(
    r"\b(?:sk|pk|rk|ghp|gho|ghu|ghs|glpat|xoxb|xoxp|AKIA|AIza)[A-Za-z0-9_\-]{10,}\b"
)
_KV_TOKEN_RE = re.compile(
    r"(?i)(\b(?:api[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token|secret[_-]?key|token|secret)\s*[:=]\s*)(?!<REDACTED_)(\"[^\"]*\"|'[^']*'|[^\s,;]+)"
)

_KV_PASSWORD_RE = re.compile(
    r"(?i)(\b(?:password|passwd|pwd|pass)\s*[:=]\s*)(?!<REDACTED_)(\"[^\"]*\"|'[^']*'|[^\s,;]+)"
)
_URL_PASS_RE = re.compile(r"(https?://[^:/@\s]+:)([^@\s]+)(@)")

_IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
)
_IPV6_RE = re.compile(
    r"(?<![:\w])(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{1,4}(?![:\w])|(?<![:\w])(?:[0-9a-fA-F]{0,4}:){2,6}::[0-9a-fA-F:]{0,16}(?![:\w])"
)

_CARD_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9])(?:\d[ -]?){12,18}\d(?![A-Za-z0-9])")
_ORDER_CONTEXT_RE = re.compile(
    r"(?i)(?:\border(?:[_\s-]*(?:id|no|num|number))?|\binvoice(?:[_\s-]*id)?|\brequest(?:[_\s-]*id)?|\btx(?:[_\s-]*id)?)\s*(?:[:=#-])?\s*(?:ORD-)?$"
)
_CARD_PREFIX_RE = re.compile(r"^(?:3[47]|4|5[1-5]|2[2-7]|6(?:011|5))")


@dataclass
class RedactResult:
    text: str
    counts: dict[str, int] = field(default_factory=dict)
    total: int = 0

    def to_dict(self) -> dict:
        return {"counts": dict(self.counts), "total": self.total}


def _luhn_valid(digits: str) -> bool:
    total = 0
    reverse_digits = digits[::-1]
    for i, ch in enumerate(reverse_digits):
        n = int(ch)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def _looks_like_card(full_text: str, start: int, raw: str) -> bool:
    digits = re.sub(r"\D", "", raw)
    if not (13 <= len(digits) <= 19):
        return False
    prefix_window = full_text[max(0, start - 32):start]
    if _ORDER_CONTEXT_RE.search(prefix_window):
        return False
    if not _CARD_PREFIX_RE.match(digits):
        return False
    return _luhn_valid(digits)


def redact_text(text: str) -> RedactResult:
    """Replace emails, passwords, tokens, card numbers, and IPs with placeholders."""
    if not text:
        return RedactResult("", {"emails": 0, "passwords": 0, "tokens": 0, "cards": 0, "ips": 0}, 0)

    counts = {"emails": 0, "passwords": 0, "tokens": 0, "cards": 0, "ips": 0}
    out = text

    def sub_count(rx: re.Pattern, repl, key: str, s: str) -> str:
        n = 0

        def _wrap(m: re.Match) -> str:
            nonlocal n
            n += 1
            return repl(m) if callable(repl) else m.expand(repl)

        res = rx.sub(_wrap, s)
        counts[key] += n
        return res

    # 1. Tokens & secrets first (so JWTs/URLs don't get partially matched elsewhere)
    out = sub_count(_BEARER_RE, "Bearer <REDACTED_TOKEN>", "tokens", out)
    out = sub_count(_JWT_RE, "<REDACTED_TOKEN>", "tokens", out)
    out = sub_count(_PREFIX_TOKEN_RE, "<REDACTED_TOKEN>", "tokens", out)
    out = sub_count(_KV_TOKEN_RE, r"\1<REDACTED_TOKEN>", "tokens", out)

    # 2. Passwords
    out = sub_count(_URL_PASS_RE, r"\1<REDACTED_PASSWORD>\3", "passwords", out)
    out = sub_count(_KV_PASSWORD_RE, r"\1<REDACTED_PASSWORD>", "passwords", out)

    # 3. Emails
    out = sub_count(_EMAIL_RE, "<REDACTED_EMAIL>", "emails", out)

    # 4. Card numbers (Luhn + prefix + non-order-context checks)
    def _card_repl(m: re.Match) -> str:
        if _looks_like_card(out, m.start(), m.group(0)):
            counts["cards"] += 1
            return "<REDACTED_CARD>"
        return m.group(0)

    out = _CARD_CANDIDATE_RE.sub(_card_repl, out)

    # 5. IP addresses
    out = sub_count(_IPV4_RE, "<REDACTED_IP>", "ips", out)
    out = sub_count(_IPV6_RE, "<REDACTED_IP>", "ips", out)

    return RedactResult(out, counts, sum(counts.values()))
