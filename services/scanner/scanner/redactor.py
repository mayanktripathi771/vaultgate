"""Redaction helpers ensuring raw secrets or PII are never persisted or logged."""

from __future__ import annotations


def redact_secret(value: str, prefix: int = 4, suffix: int = 4) -> str:
    """Mask the middle portion of a sensitive token.

    Values that are short enough to reveal too much information are replaced
    entirely with asterisks.
    """
    cleaned = value.strip()
    if len(cleaned) <= prefix + suffix + 2:
        return "*" * max(len(cleaned), 4)
    return f"{cleaned[:prefix]}****{cleaned[-suffix:]}"


def redact_email(value: str) -> str:
    """Mask the local-part of an email address while keeping the domain visible."""
    cleaned = value.strip()
    if "@" not in cleaned:
        return redact_secret(cleaned, prefix=1, suffix=0)
    local, domain = cleaned.split("@", 1)
    if len(local) <= 1:
        masked_local = "*"
    else:
        masked_local = f"{local[0]}***"
    return f"{masked_local}@{domain}"


def redact_card(value: str) -> str:
    """Keep only the last 4 digits of a payment card number."""
    digits = "".join(ch for ch in value if ch.isdigit())
    if len(digits) < 4:
        return "****"
    return f"****-****-****-{digits[-4:]}"
