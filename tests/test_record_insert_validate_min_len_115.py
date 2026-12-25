"""Regression test for tools/record_insert_115.py: the ProtectionInfo
validator's minimum key length is the owner's cap_offset field.

0x5f0e890 passes its owner (%r13) to 0x5f09b10 as %rsi (0x5f0ea73).
The validator reads *(*(owner+0x10)+0x28) (0x5f09b77, 0x5f09b7d), adds
8 and rejects a shorter internal key (0x5f09b81..0x5f09b88). The caller
subtracts the same qword from the part-1 length at 0x5f0ea9e..0x5f0eaa6.

Usage (from the repository root):
    python3 tests/test_record_insert_validate_min_len_115.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import record_insert_115 as model

CHECKS = [0]
TOO_SHORT = b"Internal key length too short"


def check(cond, label):
    CHECKS[0] += 1
    if not cond:
        raise AssertionError("check failed: %s" % label)


def run(key, cap_offset, protection, flag):
    """One insert with an all-zero hash64, so protection 0 matches."""
    calls = []
    slots = {off: "canonical"
             for off in (0x10, 0x18, 0x20, 0x28, 0x30, 0x38, 0x40)}
    slots[0x08] = lambda keybuf, *rest: calls.append(0x08)
    owner = model.fresh_owner(width=8)
    owner["cap_offset"] = cap_offset
    owner["products"][0xA50] = {
        "slot0": None, "inner_slot2": bytearray, "slots": slots}
    counters = {"total": 0, "count": 0, "typed": 0}
    out = bytearray(b"\xaa" * 16)
    status, message, events = model.record_insert(
        owner, out, (key, len(key)), (b"val", 3), 42, 0,
        direct=protection, protection=protection, flag=flag,
        counters=counters, hash64=lambda data, length, seed: 0)
    return status, message, events, owner, counters, out, calls


def main():
    for flag in (0, 1):
        # Key shorter than the field: 0x5f09b88 takes the jb to
        # 0x5f09ce0, and the caller leaves through 0x5f0efd0 before
        # any commit, counter or min-install store.
        for size in (0, 3, 7):
            status, message, events, owner, counters, out, calls = run(
                b"k" * size, 8, 0, flag)
            label = "size %d flag %d" % (size, flag)
            check((status, message) == ("corruption", TOO_SHORT),
                  "short key rejected, " + label)
            check(events == ["buffer", "resolve", "validate_fail"],
                  "nothing runs after the failure, " + label)
            check(out == b"\x02" + bytes(5) + b"\xaa\xaa" + bytes(8),
                  "Corruption status stored, " + label)
            check(calls == [] and owner["a70"] == 0
                  and owner["a68"] == 0 and owner["a78"] == 0
                  and owner["c18"] == 0
                  and counters == {"total": 0, "count": 0, "typed": 0},
                  "no owner or counter mutation, " + label)
        # jb is strict: a key equal to the field passes, as does a
        # longer one.
        for size in (8, 9):
            result = run(b"k" * size, 8, 0, flag)
            check(result[0] == "ok" and "validate_ok" in result[2],
                  "size %d accepted, flag %d" % (size, flag))
        # A zero field leaves the minimum at the 8-byte trailer.
        check(run(b"", 0, 0, flag)[0] == "ok",
              "zero field accepts an empty key, flag %d" % flag)
        # The null protection pointer skips the validator (0x5f0ea69).
        result = run(b"key", 8, None, flag)
        check(result[0] == "ok" and "validate_ok" not in result[2],
              "null protection skips the check, flag %d" % flag)
    print("OK: %d checks passed" % CHECKS[0])


if __name__ == "__main__":
    main()
