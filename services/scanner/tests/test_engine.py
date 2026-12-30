"""Unit tests for the VaultGate DLP scanning engine, rules, entropy, and redaction."""

from __future__ import annotations

from scanner.detectors import luhn_valid
from scanner.engine import Severity, scan_bytes
from scanner.redactor import redact_card, redact_email, redact_secret


def test_clean_file_has_no_findings() -> None:
    content = b"Hello team,\nHere is the Q4 architecture summary without any credentials.\n"
    result = scan_bytes(content)
    assert result.highest_severity == Severity.NONE
    assert result.total_findings == 0
    assert result.should_quarantine is False
    assert result.binary_skipped is False


def test_detects_and_redacts_aws_access_key() -> None:
    fake_key = "AKIA" + "IOSFODNN7EXAMPLE"
    content = f"AWS_ACCESS_KEY_ID={fake_key}\n".encode()
    result = scan_bytes(content)

    assert result.highest_severity == Severity.CRITICAL
    assert result.should_quarantine is True
    assert any(f.rule_id == "AWS_ACCESS_KEY" for f in result.findings)
    # Guarantee the raw secret never appears in serialized output.
    serialized = str(result.to_dict())
    assert fake_key not in serialized
    assert "AKIA****MPLE" in serialized


def test_detects_private_key_header_without_leaking() -> None:
    header = "-----BEGIN " + "RSA PRIVATE KEY-----"
    result = scan_bytes(header.encode())
    assert result.highest_severity == Severity.CRITICAL
    finding = result.findings[0]
    assert finding.rule_id == "PRIVATE_KEY_HEADER"
    assert finding.snippet == "-----BEGIN [REDACTED] PRIVATE KEY-----"


def test_detects_github_and_slack_tokens_redacted() -> None:
    gh_token = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
    slack_token = "xoxb-" + "1234567890-1234567890-AbCdEfGhIjKlMnOpQrStUvWx"
    payload = f"GH={gh_token}\nSLACK={slack_token}\n".encode()

    result = scan_bytes(payload)
    rule_ids = {f.rule_id for f in result.findings}
    assert "GITHUB_TOKEN" in rule_ids
    assert "SLACK_TOKEN" in rule_ids
    assert result.should_quarantine is True
    serialized = str(result.to_dict())
    assert gh_token not in serialized
    assert slack_token not in serialized


def test_detects_valid_credit_card_and_ignores_invalid_luhn() -> None:
    valid_card = "4532" + " 0151" + " 1283" + " 0366"
    invalid_card = "4532" + " 0151" + " 1283" + " 0367"

    assert luhn_valid(valid_card) is True
    assert luhn_valid(invalid_card) is False
    assert luhn_valid("0000 0000 0000 0000") is False

    res_valid = scan_bytes(f"card={valid_card}".encode())
    assert any(f.rule_id == "CREDIT_CARD" for f in res_valid.findings)
    assert res_valid.findings[0].snippet == "****-****-****-0366"

    res_invalid = scan_bytes(f"ref={invalid_card}".encode())
    assert not any(f.rule_id == "CREDIT_CARD" for f in res_invalid.findings)


def test_detects_email_as_low_severity_without_quarantine() -> None:
    result = scan_bytes(b"contact=alice.tanaka@example.jp\n")
    assert result.highest_severity == Severity.LOW
    assert result.should_quarantine is False
    assert result.findings[0].snippet == "a***@example.jp"


def test_high_entropy_secret_detection_and_placeholder_exclusion() -> None:
    random_secret = "k9P2mX7qR4vT8wZ1bN6cJ3fH5yL0sD"
    placeholder = "your_placeholder_secret_value_here"

    res_real = scan_bytes(f"api_key={random_secret}\n".encode())
    assert any(f.rule_id == "HIGH_ENTROPY_SECRET" for f in res_real.findings)
    assert random_secret not in str(res_real.to_dict())

    res_placeholder = scan_bytes(f"api_key={placeholder}\n".encode())
    assert not any(f.rule_id == "HIGH_ENTROPY_SECRET" for f in res_placeholder.findings)


def test_binary_payload_is_skipped_safely() -> None:
    binary = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" + b"\x00" * 128
    result = scan_bytes(binary)
    assert result.binary_skipped is True
    assert result.total_findings == 0
    assert result.highest_severity == Severity.NONE


def test_redactor_edge_cases() -> None:
    assert redact_secret("short") == "*****"
    assert redact_email("a@example.com") == "*@example.com"
    assert redact_card("12") == "****"
