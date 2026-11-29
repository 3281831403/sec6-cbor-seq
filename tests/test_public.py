"""Public contract tests for CBOR sequences."""

from __future__ import annotations

import pytest

from cbseq import parse_sequence


def test_truncated_byte_string_is_rejected() -> None:
    with pytest.raises(ValueError):
        parse_sequence(b"\x43ab")


def test_non_minimal_integer_is_rejected() -> None:
    with pytest.raises(ValueError):
        parse_sequence(b"\x18\x05")


def test_duplicate_map_key_is_rejected() -> None:
    with pytest.raises(ValueError):
        parse_sequence(b"\xa2\x01\x01\x01\x02")


def test_invalid_utf8_text_is_rejected() -> None:
    with pytest.raises(ValueError):
        parse_sequence(b"\x63\xff\xfe\xfd")


def test_nesting_depth_is_limited() -> None:
    with pytest.raises(ValueError):
        parse_sequence(b"\x81" * 40 + b"\x00")