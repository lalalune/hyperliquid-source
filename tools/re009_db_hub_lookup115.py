#!/usr/bin/env python3
"""Verify the node115 DB-hub byte-key lookup evidence."""

from __future__ import annotations


def strict_int(value, base=None):
    if base is not None:
        if isinstance(base, bool) or not isinstance(base, int):
            raise TypeError("strict_int() base must be an int")
        if base != 0 and not 2 <= base <= 36:
            raise ValueError("strict_int() base must be 0 or 2..36")
    if isinstance(value, bool):
        raise TypeError("strict_int() refuses bool packet integers")
    if isinstance(value, int):
        if base is not None:
            raise TypeError("int() can't convert non-string with explicit base")
        return int(value)
    if not isinstance(value, str):
        raise TypeError(
            f"strict_int() refuses {type(value).__name__} packet integers")
    effective = 10 if base is None else base
    body = value[1:] if value.startswith("-") else value
    if not body:
        raise ValueError(f"malformed packet integer: {value!r}")
    digits, digit_base = body, effective
    prefix = body[:2].lower()
    if prefix in ("0x", "0o", "0b"):
        prefix_base = {"0x": 16, "0o": 8, "0b": 2}[prefix]
        if effective not in (0, prefix_base):
            raise ValueError(f"malformed packet integer: {value!r}")
        digits, digit_base = body[2:], prefix_base
    elif effective == 0:
        digit_base = 10
        if len(body) > 1 and body[0] == "0":
            raise ValueError(f"malformed packet integer: {value!r}")
    if not digits:
        raise ValueError(f"malformed packet integer: {value!r}")
    for char in digits:
        if "0" <= char <= "9":
            digit = ord(char) - 48
        elif "a" <= char <= "z":
            digit = ord(char) - 87
        elif "A" <= char <= "Z":
            digit = ord(char) - 55
        else:
            raise ValueError(f"malformed packet integer: {value!r}")
        if digit >= digit_base:
            raise ValueError(f"malformed packet integer: {value!r}")
    return int(value, effective)

import csv
import hashlib
import io
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / "artifacts/node/115/hl-node"
CASES = (
    ROOT
    / "research/work-items/RE-009-node115-db-hub-byte-key-lookup/target-smoke.tsv"
)

TARGET_SIZE = 105_896_032
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BODY_FILE_OFFSET = 0x1691CA0
BODY_SIZE = 841
BODY_SHA256 = "01f207a1ef95d113cf325e6b26a93e18260f89a6d96269823b1b70f75383be75"
EXPECTED_CASES = 1284
# The four singleton probes in generate-cases.py must retain their full
# query words, even where two inputs compare as the same native byte.
SPECIAL_QUERIES = {
    "height_zero_hit": 7,
    "height_zero_miss": 8,
    "high_bits_low_zero": 0x100,
    "high_bits_low_ff": 0x1FF,
}

WINDOWS = (
    (
        "root_height_and_count",
        0x1691D0F,
        "498b47184885c00f8450020000498b4f20450fb6e50fb770624889f748f7df48c7c"
        "2ffffffff66662e0f1f840000000000",
    ),
    (
        "scan_equal_and_continue",
        0x1691D40,
        "4c8d04174983f8ff7436440fb64410654d39c4410f9cc1410f9fc04528c848ffc2"
        "4180f80174d9410fb6f085f67425",
    ),
    (
        "descend_and_missing",
        0x1691D80,
        "4889f24883e9010f82df010000488b44d070eb904189ef",
    ),
)

CASE_KEYS = {
    "empty": [],
    "single_zero": [0],
    "single_255": [255],
    "edges": [0, 127, 128, 255],
    "all_bytes": list(range(256)),
    "height_zero_hit": [7, 9],
    "height_zero_miss": [7, 9],
    "high_bits_low_zero": [0, 255],
    "high_bits_low_ff": [0, 255],
}


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _scan(keys: list[int], query: int) -> tuple[str, str]:
    byte = query & 0xFF
    for index, key in enumerate(keys):
        if byte > key:
            continue
        if byte == key:
            return "found", str(index)
        return "missing", ""
    return "missing", ""


def verify_binary(data: bytes, expected_sha256: str = TARGET_SHA256) -> dict[str, int]:
    # Exact spellings only, as in the sibling evidence verifiers:
    # a bytearray/memoryview/bytes-subclass binary, a str-subclass
    # digest, and non-buffer inputs otherwise reach the size/digest
    # checks (or crash raw with TypeError) instead of refusing.
    if type(data) is not bytes or type(expected_sha256) is not str:
        raise ValueError(
            "verify_binary requires exact bytes data and exact str expected_sha256")
    if len(data) != TARGET_SIZE:
        raise ValueError("wrong node115 size")
    if _sha256(data) != expected_sha256:
        raise ValueError("wrong node115 digest")
    body = data[BODY_FILE_OFFSET : BODY_FILE_OFFSET + BODY_SIZE]
    if len(body) != BODY_SIZE or _sha256(body) != BODY_SHA256:
        raise ValueError("wrong selected FDE body")
    verify_windows(data)
    return {"body_bytes": BODY_SIZE, "selected_windows": len(WINDOWS)}


def verify_windows(data: bytes) -> None:
    if type(data) is not bytes:
        raise ValueError("verify_windows requires exact bytes data")
    for label, offset, expected_hex in WINDOWS:
        expected = bytes.fromhex(expected_hex)
        if data[offset : offset + len(expected)] != expected:
            raise ValueError(f"wrong selected window: {label}")


def verify_cases(text: str) -> int:
    if type(text) is not str:
        raise ValueError("verify_cases requires exact str text")
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError("verify_cases text must be UTF-8 text") from None
    reader = csv.DictReader(io.StringIO(text), delimiter="\t")
    if reader.fieldnames != ["case", "height", "query", "result", "value_index"]:
        raise ValueError("wrong case columns")
    seen = set()
    for row in reader:
        if None in row or any(value is None for value in row.values()):
            raise ValueError(f"malformed case row: {row}")
        case = row["case"]
        if case not in CASE_KEYS:
            raise ValueError(f"unknown case: {case}")
        query = strict_int(row["query"])
        if not 0 <= query <= 0xFFFFFFFF:
            raise ValueError(f"query outside u32: {query}")
        expected_height = "0" if case.startswith("height_zero_") else "1"
        if row["height"] != expected_height:
            raise ValueError(
                f"wrong height for case {case}: {row['height']}")
        key = (case, query)
        if key in seen:
            raise ValueError(f"duplicate case row: {key}")
        seen.add(key)
        if case in SPECIAL_QUERIES:
            if query != SPECIAL_QUERIES[case]:
                raise ValueError(f"wrong probe query: {key}")
        elif query > 0xFF:
            raise ValueError(f"expected byte query: {key}")
        result, value_index = _scan(CASE_KEYS[case], query)
        if (row["result"], row["value_index"]) != (result, value_index):
            raise ValueError(f"case mismatch: {case} / {query}")
    # Uniqueness over five byte sweeps and four fixed probes makes
    # this count sufficient to establish coverage in any row order.
    rows = len(seen)
    if rows != EXPECTED_CASES:
        raise ValueError(f"wrong case count: expected {EXPECTED_CASES}, got {rows}")
    return rows


def verify(data: bytes | None = None, cases: str | None = None) -> dict[str, int]:
    if type(data) not in (bytes, type(None)) or type(cases) not in (str, type(None)):
        raise ValueError(
            "verify requires exact bytes/None data and exact str/None cases")
    binary = TARGET.read_bytes() if data is None else data
    case_text = CASES.read_text(encoding="ascii") if cases is None else cases
    metrics = verify_binary(binary)
    metrics["cases"] = verify_cases(case_text)
    return metrics


def main() -> int:
    try:
        metrics = verify()
    except (OSError, ValueError) as error:
        print(f"re009_db_hub_lookup115: {error}", file=sys.stderr)
        return 1
    print(f"target_sha256={TARGET_SHA256}")
    print(f"fde_body_bytes={metrics['body_bytes']}")
    print(f"selected_windows={metrics['selected_windows']}")
    print(f"cases={metrics['cases']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
