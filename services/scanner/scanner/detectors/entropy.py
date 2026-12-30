"""Shannon entropy heuristic detector for unknown high-entropy secrets."""

from __future__ import annotations

import math
import re
from collections import Counter

from ..redactor import redact_secret

_ASSIGNMENT_RE = re.compile(
    r"(?i)\b(password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|signing[_-]?key)\b"
    r"\s*[:=]\s*['\"]?([A-Za-z0-9/+_\-=]{20,128})['\"]?"
)

_PLACEHOLDER_MARKERS = ("example", "changeme", "placeholder", "your_", "dummy", "redacted")


def shannon_entropy(value: str) -> float:
    """Compute base-2 Shannon entropy (bits per character) for a string."""
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def detect_high_entropy_assignments(
    lines: list[str],
    threshold: float = 3.8,
) -> list[dict[str, object]]:
    """Flag high-entropy values assigned to sensitive configuration keys."""
    findings: list[dict[str, object]] = []
    for line_no, line in enumerate(lines, start=1):
        for match in _ASSIGNMENT_RE.finditer(line):
            key_name, value = match.group(1), match.group(2)
            lowered = value.lower()
            if any(marker in lowered for marker in _PLACEHOLDER_MARKERS):
                continue
            entropy = shannon_entropy(value)
            if entropy >= threshold:
                findings.append(
                    {
                        "rule_id": "HIGH_ENTROPY_SECRET",
                        "title": f"High-entropy value assigned to '{key_name}'",
                        "severity": "HIGH",
                        "line_number": line_no,
                        "snippet": redact_secret(value, prefix=2, suffix=2),
                        "entropy": round(entropy, 2),
                    }
                )
    return findings
