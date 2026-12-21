"""Tests for node #115's record-fill routine at 0x5f6eb50.

Each case is a target-grounded expectation read off the verbatim
disassembly in research/work-items/RE-001-record-fill-115/.
Run from the repository root: python3 tests/test_record_fill_115.py
"""

import json
import sys
from collections import Counter, defaultdict
from collections.abc import Mapping
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from record_fill_115 import record_fill  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-001-record-fill-115"


def check(name, actual, expected):
    if actual != expected:
        raise AssertionError("%s: got %r, want %r" % (name, actual, expected))


def expect_raises(name, func, *args):
    try:
        func(*args)
    except ValueError:
        return
    raise AssertionError("%s: expected ValueError" % name)


def fresh_dst(gate):
    return {0x58: 0, 0x60: 0xDEAD, 0x70: 0, 0x7C: 0, 0x7D: 0,
            0x7F: 0, 0x134: gate}


def check_changing_inputs():
    # Mapping.__contains__ can read the value. A second access leaks
    # a different value even if the first one passed validation.
    reads = []

    class Source(Mapping):
        def __init__(self, fields):
            self.fields = fields

        def __iter__(self):
            return iter(self.fields)

        def __len__(self):
            return len(self.fields)

        def __getitem__(self, key):
            reads.append(key)
            return self.fields[key] if reads.count(key) == 1 else True

    class Edit(dict):
        def __getitem__(self, key):
            if key == 0x134:
                reads.append(key)
            return super().__getitem__(key)

    def maximum(ptr, edit):
        reads.append("call")
        check("first pointer", ptr, 19)
        check("next file at call", edit[0x58], 12)
        check("sequence at call", edit[0x70], 31)
        check("flags at call", (edit[0x7C], edit[0x7F], edit[0x7D]), (1, 1, 0))
        return 0x100000055

    for gate in (0x100, 0x101):
        reads.clear()
        fields = {0xD8: (1 << 64) + 12}
        if gate == 0x101:
            fields[0x40] = (1 << 64) + 19
        dst = Edit(fresh_dst(gate))
        record_fill(Source(fields), dst, (1 << 64) + 31, maximum)
        tail = [0x40, "call"] if gate == 0x101 else []
        check("single ordered loads", reads, [0xD8, 0x134] + tail)
        check("copied first next file", dst[0x58], 12)
        check("maximum", dst[0x60], 0x55 if tail else 0xDEAD)


def main():
    count = 0

    # Zero-gate arm: the four unconditional writes happen, the
    # oracle is never called, and +0x7d/+0x60 are left alone.
    calls = []
    src = {0xD8: 0x1122334455667788, 0x40: 0x9999}
    dst = fresh_dst(0)
    record_fill(src, dst, 0xAABBCCDDEEFF0011, calls.append)
    check("zero gate dst+0x58", dst[0x58], 0x1122334455667788)
    check("zero gate dst+0x70", dst[0x70], 0xAABBCCDDEEFF0011)
    check("zero gate dst+0x7c", dst[0x7C], 1)
    check("zero gate dst+0x7f", dst[0x7F], 1)
    check("zero gate dst+0x7d untouched", dst[0x7D], 0)
    check("zero gate dst+0x60 untouched", dst[0x60], 0xDEAD)
    check("zero gate oracle not called", calls, [])
    count += 1

    # Nonzero-gate arm: oracle called with (src+0x40, dst), then
    # +0x7d set and the 32-bit return stored at +0x60.
    seen = []
    src = {0xD8: 0, 0x40: 0x4242}
    dst = fresh_dst(0xFF)
    record_fill(src, dst, 0, lambda a, d: seen.append((a, d)) or 0x12345678)
    check("nonzero gate oracle arg", seen[0][0], 0x4242)
    check("nonzero gate oracle got dst", seen[0][1] is dst, True)
    check("nonzero gate dst+0x7d", dst[0x7D], 1)
    check("nonzero gate dst+0x60", dst[0x60], 0x12345678)
    count += 1

    # The 32-bit store truncates: only the low dword is kept.
    dst = fresh_dst(1)
    record_fill({0xD8: 5, 0x40: 7}, dst, 9,
                lambda a, d: 0x1_00000002)
    check("32-bit truncation at +0x60", dst[0x60], 2)
    count += 1

    # Zero src+0xd8 and zero pointer qword copy through unchanged.
    dst = fresh_dst(0)
    record_fill({0xD8: 0, 0x40: 1}, dst, 0, lambda a, d: 0)
    check("zero copy dst+0x58", dst[0x58], 0)
    check("zero copy dst+0x70", dst[0x70], 0)
    count += 1

    # Missing-field guards: src+0xd8 and dst+0x134 are always
    # required; src+0x40 is required only on the nonzero-gate arm,
    # so its absence is harmless on the zero arm.
    expect_raises("missing src+0xd8", record_fill, {}, fresh_dst(0),
                  0, lambda a, d: 0)
    bad = fresh_dst(0)
    del bad[0x134]
    expect_raises("missing dst+0x134", record_fill, {0xD8: 1}, bad,
                  0, lambda a, d: 0)
    dst = fresh_dst(0)
    record_fill({0xD8: 1}, dst, 0, lambda a, d: 0)
    check("zero arm needs no src+0x40", dst[0x58], 1)
    expect_raises("missing src+0x40 on taken arm", record_fill,
                  {0xD8: 1}, fresh_dst(3), 0, lambda a, d: 0)
    count += 1

    # A missing taken-arm field raises before any write: dst must
    # not be left half-filled for a caller that catches ValueError.
    dst = fresh_dst(3)
    before = dict(dst)
    expect_raises("missing src+0x40 leaves dst untouched", record_fill,
                  {0xD8: 1}, dst, 9, lambda a, d: 0)
    check("dst untouched on missing src+0x40", dst, before)
    dst = fresh_dst(3)
    del dst[0x7D]
    before = dict(dst)
    expect_raises("missing dst+0x7d leaves dst untouched", record_fill,
                  {0xD8: 1, 0x40: 2}, dst, 9, lambda a, d: 0)
    check("dst untouched on missing dst+0x7d", dst, before)
    count += 1

    # Native widths: the gate is one byte (cmpb $0x0,0x134(%rsi)
    # at 0x5f6eb66), so 0x100 takes the zero arm -- no oracle call,
    # no src+0x40 needed, +0x7d/+0x60 untouched -- while 0x101
    # takes the nonzero arm. The copied qwords (src+0xd8, [rdx])
    # and the qword passed to the callee (src+0x40) truncate to
    # 64 bits.
    calls = []
    dst = fresh_dst(0x100)
    record_fill({0xD8: (1 << 64) + 5}, dst, (1 << 64) + 7,
                calls.append)
    check("gate 0x100 is zero byte, oracle not called", calls, [])
    check("gate 0x100 dst+0x7d untouched", dst[0x7D], 0)
    check("gate 0x100 dst+0x60 untouched", dst[0x60], 0xDEAD)
    check("qword copy dst+0x58 truncates", dst[0x58], 5)
    check("qword copy dst+0x70 truncates", dst[0x70], 7)
    seen = []
    dst = fresh_dst(0x101)
    record_fill({0xD8: 0, 0x40: (1 << 64) + 0x4242}, dst, 0,
                lambda a, d: seen.append(a) or 0)
    check("gate 0x101 oracle arg truncates", seen, [0x4242])
    count += 1

    # Exact-integer operands: bool must not alias a qword/byte and
    # float/string operands raise ValueError, not TypeError. Every
    # rejection before the writes leaves dst untouched; a bool
    # callee return is rejected before +0x7d/+0x60 are written.
    # src+0x40 stays unread on the zero arm, even when malformed.
    for name, src, gate, ptr in (
            ("bool src+0xd8", {0xD8: True}, 0, 0),
            ("float src+0xd8", {0xD8: 1.0}, 0, 0),
            ("bool gate", {0xD8: 1, 0x40: 2}, True, 0),
            ("string gate", {0xD8: 1}, "1", 0),
            ("bool ptr_qword", {0xD8: 1}, 0, True),
            ("float ptr_qword", {0xD8: 1}, 0, 1.0),
            ("bool src+0x40 taken", {0xD8: 1, 0x40: True}, 1, 0),
            ("string src+0x40 taken", {0xD8: 1, 0x40: "2"}, 1, 0)):
        dst = fresh_dst(gate)
        before = dict(dst)
        expect_raises(name, record_fill, src, dst, ptr,
                      lambda a, d: 0)
        check(name + " leaves dst untouched", dst, before)
    dst = fresh_dst(1)
    before = dict(dst)
    expect_raises("bool callee return", record_fill,
                  {0xD8: 1, 0x40: 2}, dst, 3, lambda a, d: True)
    check("bool callee return +0x7d untouched", dst[0x7D], 0)
    check("bool callee return +0x60 untouched", dst[0x60], 0xDEAD)
    # The callee observes the unconditional stores, but a refused
    # return rolls every written field back: the edit is not left
    # half-filled for a caller that catches ValueError. The same
    # holds when the callee itself raises.
    check("bool callee return leaves dst untouched", dst, before)
    for name, oracle in (
            ("float callee return", lambda a, d: 1.0),
            ("string callee return", lambda a, d: "7")):
        dst = fresh_dst(1)
        before = dict(dst)
        expect_raises(name, record_fill,
                      {0xD8: 1, 0x40: 2}, dst, 3, oracle)
        check(name + " leaves dst untouched", dst, before)
    dst = fresh_dst(1)
    before = dict(dst)

    def raising_oracle(a, d):
        raise RuntimeError("callee failed")

    try:
        record_fill({0xD8: 1, 0x40: 2}, dst, 3, raising_oracle)
    except RuntimeError:
        pass
    else:
        raise AssertionError("raising callee: expected RuntimeError")
    check("raising callee leaves dst untouched", dst, before)
    dst = fresh_dst(0x100)
    record_fill({0xD8: 1, 0x40: True}, dst, 0, lambda a, d: 0)
    check("zero arm leaves malformed src+0x40 unread", dst[0x58], 1)
    count += 1

    check_changing_inputs()
    count += 1

    # A non-callable oracle on the nonzero-gate arm refuses
    # before any store lands (no half-fill, no rollback
    # writes); the zero-gate arm leaves it unread. The dst
    # snapshot is single-load: no membership probe may read
    # the required fields a second time.
    dst = fresh_dst(1)
    before = dict(dst)
    expect_raises("non-callable oracle", record_fill,
                  {0xD8: 1, 0x40: 2}, dst, 3, None)
    check("non-callable oracle leaves dst untouched", dst, before)
    dst = fresh_dst(0)
    record_fill({0xD8: 1, 0x40: 2}, dst, 3, None)
    check("zero arm leaves oracle unread", dst[0x58], 1)

    class NoProbe(dict):
        def __contains__(self, key):
            raise AssertionError("dst membership probed")

    dst = NoProbe(fresh_dst(1))
    record_fill({0xD8: 1, 0x40: 2}, dst, 3, lambda a, d: 7)
    check("single-load snapshot fills", dst[0x60], 7)
    count += 1

    # Defaulting dict subclasses must not fabricate absent
    # fields: defaultdict auto-inserts its default on lookup and
    # Counter returns 0, so a missing src+0xd8 / dst gate /
    # required dst field was silently modelled as a known zero
    # instead of raising the documented missing-field ValueError.
    # The refusal must not insert the field or write anything.
    dst = fresh_dst(0)
    before = dict(dst)
    expect_raises("defaultdict src missing +0xd8", record_fill,
                  defaultdict(int), dst, 7, lambda a, d: 0)
    check("defaultdict src leaves dst untouched", dst, before)
    expect_raises("Counter src missing +0xd8", record_fill,
                  Counter(), fresh_dst(0), 7, lambda a, d: 0)
    dst = Counter({0x58: 0})
    expect_raises("Counter dst missing gate/fields", record_fill,
                  {0xD8: 5}, dst, 7, lambda a, d: 0)
    check("Counter dst untouched", dict(dst), {0x58: 0})
    bad = fresh_dst(1)
    del bad[0x7D]
    dst = defaultdict(int, bad)
    expect_raises("defaultdict dst missing +0x7d", record_fill,
                  {0xD8: 1, 0x40: 2}, dst, 3, lambda a, d: 7)
    check("defaultdict dst not auto-inserted", 0x7D in dst, False)
    check("defaultdict dst untouched", dict(dst), bad)
    # A defaulting dst carrying every field still fills normally.
    dst = defaultdict(int, fresh_dst(1))
    record_fill({0xD8: 5, 0x40: 7}, dst, 9, lambda a, d: 0x55)
    check("complete defaultdict dst fills",
          (dst[0x58], dst[0x70], dst[0x60]), (5, 9, 0x55))
    count += 1

    # Packet checks: semantic records only, bound to the digest,
    # with the single census site.
    records = json.loads((PACKET / "records.json").read_text())
    check("records task", records["task"], "RE-001")
    check("records node", records["node"], 115)
    check("records routine", records["routine"]["address"], "0x5f6eb50")
    check("records census",
          records["census"]["routine_0x5f6eb50"]["direct_calls"],
          ["0x5f95d03"])
    check("records callee", records["routine"]["callee"].split()[0],
          "0x5d8d0c0")
    if "endbr64" in json.dumps(records):
        raise AssertionError("records carry instruction-level detail")
    count += 1

    print("%d model checks passed" % count)


if __name__ == "__main__":
    main()
