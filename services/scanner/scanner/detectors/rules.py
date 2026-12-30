"""Compiled regex-based DLP rules with optional post-validation and redaction."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass

from ..redactor import redact_card, redact_email, redact_secret


@dataclass(frozen=True)
class Rule:
    rule_id: str
    title: str
    severity: str
    pattern: re.Pattern[str]
    redactor: Callable[[str], str] = redact_secret
    validator: Callable[[str], bool] | None = None
    group: int = 0


def luhn_valid(candidate: str) -> bool:
    """Validate a payment card number candidate using the Luhn checksum."""
    digits = [int(ch) for ch in candidate if ch.isdigit()]
    if not (13 <= len(digits) <= 19):
        return False
    # Reject trivial repeating sequences like 0000-0000-0000-0000.
    if len(set(digits)) == 1:
        return False
    checksum = 0
    parity = len(digits) % 2
    for idx, digit in enumerate(digits):
        if idx % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        checksum += digit
    return checksum % 10 == 0


def _redact_private_key(_: str) -> str:
    return "-----BEGIN [REDACTED] PRIVATE KEY-----"


RULES: tuple[Rule, ...] = (
    Rule(
        rule_id="AWS_ACCESS_KEY",
        title="AWS Access Key ID",
        severity="CRITICAL",
        pattern=re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b"),
        redactor=lambda v: redact_secret(v, prefix=4, suffix=4),
    ),
    Rule(
        rule_id="AWS_SECRET_KEY",
        title="AWS Secret Access Key assignment",
        severity="CRITICAL",
        pattern=re.compile(
            r"(?i)\baws_secret_access_key\b\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{40})['\"]?"
        ),
        redactor=lambda v: redact_secret(v, prefix=3, suffix=3),
        group=1,
    ),
    Rule(
        rule_id="PRIVATE_KEY_HEADER",
        title="Private cryptographic key header",
        severity="CRITICAL",
        pattern=re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
        redactor=_redact_private_key,
    ),
    Rule(
        rule_id="GITHUB_TOKEN",
        title="GitHub personal access token",
        severity="HIGH",
        pattern=re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,82})\b"),
        redactor=lambda v: redact_secret(v, prefix=4, suffix=4),
    ),
    Rule(
        rule_id="SLACK_TOKEN",
        title="Slack API token",
        severity="HIGH",
        pattern=re.compile(r"\bxox[baprs]-[0-9]{8,13}-[0-9]{8,13}-[A-Za-z0-9]{16,32}\b"),
        redactor=lambda v: redact_secret(v, prefix=5, suffix=4),
    ),
    Rule(
        rule_id="GOOGLE_API_KEY",
        title="Google API key",
        severity="HIGH",
        pattern=re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"),
        redactor=lambda v: redact_secret(v, prefix=4, suffix=4),
    ),
    Rule(
        rule_id="JWT_TOKEN",
        title="JSON Web Token",
        severity="MEDIUM",
        pattern=re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
        redactor=lambda v: redact_secret(v, prefix=6, suffix=4),
    ),
    Rule(
        rule_id="CREDIT_CARD",
        title="Payment card number (Luhn-validated)",
        severity="HIGH",
        pattern=re.compile(r"(?<!\d)(?:\d[ -]?){13,18}\d(?!\d)"),
        redactor=redact_card,
        validator=luhn_valid,
    ),
    Rule(
        rule_id="EMAIL_ADDRESS",
        title="Email address (PII)",
        severity="LOW",
        pattern=re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        redactor=redact_email,
    ),
)


def detect_rule_matches(lines: list[str]) -> list[dict[str, object]]:
    """Run all compiled DLP rules line-by-line and return redacted finding dicts."""
    findings: list[dict[str, object]] = []
    for line_no, line in enumerate(lines, start=1):
        for rule in RULES:
            for match in rule.pattern.finditer(line):
                raw = match.group(rule.group)
                if rule.validator and not rule.validator(raw):
                    continue
                findings.append(
                    {
                        "rule_id": rule.rule_id,
                        "title": rule.title,
                        "severity": rule.severity,
                        "line_number": line_no,
                        "snippet": rule.redactor(raw),
                    }
                )
    return findings
