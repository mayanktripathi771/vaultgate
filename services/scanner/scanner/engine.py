"""Core DLP scanning engine orchestrating decoding, rule checks, and severity scoring."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import StrEnum

from .detectors import detect_high_entropy_assignments, detect_rule_matches

MAX_FINDINGS = 50


class Severity(StrEnum):
    NONE = "NONE"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


_SEVERITY_RANK: dict[str, int] = {
    Severity.NONE: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


@dataclass(frozen=True)
class Finding:
    rule_id: str
    title: str
    severity: str
    line_number: int
    snippet: str
    entropy: float | None = None

    def to_dict(self) -> dict[str, object]:
        data = asdict(self)
        if data["entropy"] is None:
            del data["entropy"]
        return data


@dataclass(frozen=True)
class ScanResult:
    highest_severity: str
    total_findings: int
    truncated: bool
    binary_skipped: bool
    findings: list[Finding] = field(default_factory=list)

    @property
    def should_quarantine(self) -> bool:
        """HIGH and CRITICAL findings trigger automatic quarantine under 'block' policy."""
        return _SEVERITY_RANK.get(self.highest_severity, 0) >= _SEVERITY_RANK[Severity.HIGH]

    def to_dict(self) -> dict[str, object]:
        return {
            "highest_severity": self.highest_severity,
            "total_findings": self.total_findings,
            "truncated": self.truncated,
            "binary_skipped": self.binary_skipped,
            "findings": [finding.to_dict() for finding in self.findings],
        }


def _looks_binary(data: bytes) -> bool:
    sample = data[:4096]
    if not sample:
        return False
    if b"\x00" in sample:
        return True
    non_text = sum(1 for byte in sample if byte < 32 and byte not in (9, 10, 13))
    return (non_text / len(sample)) > 0.15


def scan_bytes(data: bytes, max_bytes: int = 10 * 1024 * 1024) -> ScanResult:
    """Scan raw object bytes and return a redacted, severity-ranked ScanResult."""
    window = data[:max_bytes]
    if _looks_binary(window):
        return ScanResult(
            highest_severity=Severity.NONE,
            total_findings=0,
            truncated=len(data) > max_bytes,
            binary_skipped=True,
            findings=[],
        )

    text = window.decode("utf-8", errors="ignore")
    lines = text.splitlines()

    raw_findings = detect_rule_matches(lines) + detect_high_entropy_assignments(lines)

    # Deduplicate overlapping findings on the same line (keep most specific rule first).
    seen: set[tuple[str, int, str]] = set()
    deduped: list[Finding] = []
    for item in raw_findings:
        key = (str(item["rule_id"]), int(item["line_number"]), str(item["snippet"]))
        if key in seen:
            continue
        seen.add(key)
        deduped.append(
            Finding(
                rule_id=str(item["rule_id"]),
                title=str(item["title"]),
                severity=str(item["severity"]),
                line_number=int(item["line_number"]),
                snippet=str(item["snippet"]),
                entropy=float(item["entropy"]) if "entropy" in item else None,
            )
        )

    deduped.sort(key=lambda f: (-_SEVERITY_RANK.get(f.severity, 0), f.line_number, f.rule_id))

    highest = deduped[0].severity if deduped else Severity.NONE
    truncated = len(data) > max_bytes or len(deduped) > MAX_FINDINGS

    return ScanResult(
        highest_severity=highest,
        total_findings=len(deduped),
        truncated=truncated,
        binary_skipped=False,
        findings=deduped[:MAX_FINDINGS],
    )
