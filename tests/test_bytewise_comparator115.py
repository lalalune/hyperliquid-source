#!/usr/bin/env python3
"""Tests for the node #115 rocksdb bytewise comparator reconstruction.

2,400 deterministic cases: transliteration vs independent model for
`Compare` (600), reverse `Compare` (300), `CompareWithoutTimestamp`
(200), reverse `CompareWithoutTimestamp` (100),
`EqualWithoutTimestamp` (200), `FindShortSuccessor` (300),
`FindShortestSeparator` (300), reverse `FindShortestSeparator`
(200) and `IsSameLengthImmediateSuccessor` (200), plus body-hash
binds to the node #115 artifact, the relocation-explained census
source hashes, the vtable (RELATIVE) slot census, and the committed
cases.tsv.

The case generator lives in the tool module
(tools/bytewise_comparator115.py); the committed cases.tsv is
written from exactly the cases the tests check.
"""
import hashlib
import json
import struct
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import bytewise_comparator115 as m

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / \
    "re-002-node115-bytewise-comparator-115"


def _binary_path():
    # Prefer the canonical artifact path, but only when it holds the
    # real binary: in this checkout it is a 134-byte git-lfs pointer,
    # so fall back to the materialized copy under work/.
    canonical = ROOT / "artifacts" / "node" / "115" / "hl-node"
    if canonical.exists():
        digest = hashlib.sha256(canonical.read_bytes()).hexdigest()
        if digest == m.ARTIFACT_SHA256:
            return canonical
    return ROOT / "artifacts" / "node" / "115" / "hl-node"


BINARY = _binary_path()

TSV_COLUMNS = [
    "kind", "index", "a_hex", "b_hex", "flag_a", "flag_b", "out",
]


def _row(case):
    row = {c: "" for c in TSV_COLUMNS}
    row["kind"] = case["kind"]
    row["index"] = str(case["index"])
    row["a_hex"] = case["a_hex"]
    row["b_hex"] = case.get("b_hex", "")
    if "flag_a" in case:
        row["flag_a"] = str(case["flag_a"])
        row["flag_b"] = str(case["flag_b"])
    row["out"] = str(case["out"])
    return row


def _expected(case):
    a = bytes.fromhex(case["a_hex"])
    b = bytes.fromhex(case.get("b_hex", ""))
    kind = case["kind"]
    if kind == "compare":
        return m.compare_model(a, b)
    if kind == "reverse_compare":
        return m.reverse_compare_model(a, b)
    if kind == "compare_without_timestamp":
        return m.compare_without_timestamp_model(
            a, case["flag_a"], b, case["flag_b"])
    if kind == "reverse_compare_without_timestamp":
        return m.reverse_compare_without_timestamp_model(
            a, case["flag_a"], b, case["flag_b"])
    if kind == "equal_without_timestamp":
        return int(m.equal_without_timestamp_model(a, b))
    if kind == "find_short_successor":
        return m.find_short_successor_model(a).hex()
    if kind == "find_shortest_separator":
        return m.find_shortest_separator_model(a, b).hex()
    if kind == "reverse_find_shortest_separator":
        return m.reverse_find_shortest_separator_model(a, b).hex()
    if kind == "is_same_length_immediate_successor":
        return int(m.is_same_length_immediate_successor_model(a, b))
    raise ValueError("unknown kind %r" % kind)


def _got(case):
    a = bytes.fromhex(case["a_hex"])
    b = bytes.fromhex(case.get("b_hex", ""))
    kind = case["kind"]
    if kind == "compare":
        return m.compare(a, b)
    if kind == "reverse_compare":
        return m.reverse_compare(a, b)
    if kind == "compare_without_timestamp":
        return m.compare_without_timestamp(a, case["flag_a"], b,
                                           case["flag_b"])
    if kind == "reverse_compare_without_timestamp":
        return m.reverse_compare_without_timestamp(
            a, case["flag_a"], b, case["flag_b"])
    if kind == "equal_without_timestamp":
        return int(m.equal_without_timestamp(a, b))
    if kind == "find_short_successor":
        return m.find_short_successor(a).hex()
    if kind == "find_shortest_separator":
        return m.find_shortest_separator(a, b).hex()
    if kind == "reverse_find_shortest_separator":
        return m.reverse_find_shortest_separator(a, b).hex()
    if kind == "is_same_length_immediate_successor":
        return int(m.is_same_length_immediate_successor(a, b))
    raise ValueError("unknown kind %r" % kind)


def test_all_cases_agree():
    cases = m.generate_cases()
    assert len(cases) == 2400
    counts = {}
    for case in cases:
        counts[case["kind"]] = counts.get(case["kind"], 0) + 1
        assert _got(case) == case["out"], case
        assert _expected(case) == case["out"], case
    assert counts == {
        "compare": 600,
        "reverse_compare": 300,
        "compare_without_timestamp": 200,
        "reverse_compare_without_timestamp": 100,
        "equal_without_timestamp": 200,
        "find_short_successor": 300,
        "find_shortest_separator": 300,
        "reverse_find_shortest_separator": 200,
        "is_same_length_immediate_successor": 200,
    }


def test_check_values_and_cross_properties():
    # Compare returns the raw memcmp value, not a normalised sign.
    assert m.compare(b"a\x00", b"a\xff") == -255
    assert m.compare(b"a\xff", b"a\x00") == 255
    assert m.compare(b"abc", b"abd") == -1
    assert m.compare(b"abd", b"abc") == 1
    assert m.compare(b"abc", b"abcd") == -1
    assert m.compare(b"abcd", b"abc") == 1
    assert m.compare(b"", b"") == 0
    # Reverse compare is the exact negation, value and all.
    for a, b in ((b"abc", b"abd"), (b"a\x00", b"a\xff"),
                 (b"abc", b"abcd"), (b"", b"a")):
        assert m.reverse_compare(a, b) == -m.compare(a, b)
    # The timestamp flags change nothing.
    for fa in (0, 1):
        for fb in (0, 1):
            assert m.compare_without_timestamp(b"abc", fa, b"abd", fb) \
                == m.compare(b"abc", b"abd")
            assert m.reverse_compare_without_timestamp(
                b"abc", fa, b"abd", fb) == m.reverse_compare(b"abc", b"abd")
    # Separator / successor spot checks. ("abc","abd") is unchanged:
    # incrementing 'c' to 'd' would equal the limit, not separate.
    assert m.find_shortest_separator(b"abc", b"abd") == b"abc"
    assert m.find_shortest_separator(b"abc", b"abde") == b"abd"
    assert m.find_shortest_separator(b"a\xff", b"b") == b"a\xff"
    assert m.find_short_successor(b"a\xff\xff") == b"b"
    assert m.find_short_successor(b"\xff\xff") == b"\xff\xff"
    assert m.reverse_find_shortest_separator(b"abd", b"abc") == b"abd"
    assert m.reverse_find_shortest_separator(b"abce", b"abc") == b"abce"
    assert m.reverse_find_shortest_separator(b"abce", b"abb") == b"abc"
    # Immediate successor: big-endian +1, same length.
    assert m.is_same_length_immediate_successor(b"\x00\xff", b"\x01\x00")
    assert not m.is_same_length_immediate_successor(b"\xff", b"\x00")
    assert not m.is_same_length_immediate_successor(b"\x00\xff", b"\x01\x01")


def test_bodies_match_census():
    binary = BINARY.read_bytes()
    census = json.loads((ROOT / m.CENSUS_PATH).read_text())
    records = {r["start"]: r for r in census["records"]}
    for name, start, end, target in m.FUNCTIONS:
        body = binary[start - 0x1000: end - 0x1000]
        digest = hashlib.sha256(body).hexdigest()
        assert digest == target, name
        record = records.get(start)
        assert record is not None, name
        assert digest == record["target_body_sha256"], name
        assert record["end"] == end, name
    assert m.verify_binary(BINARY) is True
    packet_hexes = {
        0x61BD730: PACKET / "is_same_length_immediate_successor115.hex",
        0x61BD950: PACKET / "equal_without_timestamp115.hex",
        0x61BD990: PACKET / "find_short_successor115.hex",
        0x61BD9E0: PACKET / "find_shortest_separator115.hex",
        0x61BDAB0: PACKET / "reverse_find_shortest_separator115.hex",
        0x61BDBF0: PACKET / "compare115.hex",
        0x61BDC40: PACKET / "compare_without_timestamp115.hex",
        0x61BDC90: PACKET / "reverse_compare_without_timestamp115.hex",
        0x61BDCF0: PACKET / "reverse_compare115.hex",
        0x61BDD50: PACKET / "compare_copy2115.hex",
        0x61BDDA0: PACKET / "reverse_compare_copy2115.hex",
    }
    for start, path in packet_hexes.items():
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        target = dict((s, t) for _n, s, _e, t in m.FUNCTIONS)[start]
        assert digest == target, hex(start)
        assert digest == records[start]["target_body_sha256"], hex(start)


def test_relocation_zeroed_source_hash():
    binary = BINARY.read_bytes()
    census = json.loads((ROOT / m.CENSUS_PATH).read_text())
    records = {r["start"]: r for r in census["records"]}
    for start, want in m.SOURCE_BODY_SHA256.items():
        record = records[start]
        body = bytearray(binary[start - 0x1000:record["end"] - 0x1000])
        offsets = m.RELOCATION_OFFSETS[start]
        if offsets is None:
            offsets = tuple(rel["offset"]
                            for rel in record["relocations"])
        for off in offsets:
            body[off:off + 4] = b"\x00\x00\x00\x00"
        assert hashlib.sha256(bytes(body)).hexdigest() == want, hex(start)
        assert want == record["source_body_sha256"], hex(start)


def test_no_direct_calls_or_lea():
    # Whole-.text E8 scan: no direct call lands on any claimed
    # function (they are reached only through vtable slots).
    for _name, start, _end, _target in m.FUNCTIONS:
        assert m.find_callers(BINARY, start) == [], hex(start)
    # Whole-.text E9 and LEA scans, each in a single pass.
    binary = BINARY.read_bytes()
    text_va, text_off, text_size = 0x1419300, 0x1418300, 0x4FD88A0
    text = binary[text_off:text_off + text_size]
    targets = {start for _n, start, _e, _t in m.FUNCTIONS}
    i = text.find(b"\xe9")
    while i >= 0:
        if i + 5 <= len(text):
            rel = struct.unpack_from("<i", text, i + 1)[0]
            assert text_va + i + 5 + rel not in targets, hex(text_va + i)
        i = text.find(b"\xe9", i + 1)
    i = text.find(bytes([0x48, 0x8D]))
    while i >= 0:
        if i + 7 <= len(text):
            modrm = text[i + 2]
            if modrm & 0xC7 == 0x05:
                disp = struct.unpack_from("<i", text, i + 3)[0]
                assert text_va + i + 7 + disp not in targets, hex(
                    text_va + i)
        i = text.find(bytes([0x48, 0x8D]), i + 1)


def test_vtable_slots_are_relative_relocations():
    text = subprocess.run(
        ["readelf", "-r", str(BINARY)], capture_output=True, text=True,
        check=True).stdout
    import re
    entries = {}
    for line in text.splitlines():
        match = re.match(r"\s*([0-9a-f]+)\s+[0-9a-f]+\s+"
                         r"R_X86_64_RELATIVE\s+([0-9a-f]+)", line)
        if match:
            entries.setdefault(int(match.group(2), 16), []).append(
                int(match.group(1), 16))
    for start, slots in m.VTABLE_SLOTS.items():
        for _vtable, vptr, offset in slots:
            slot = vptr + offset
            assert slot in entries.get(start, []), (hex(start), hex(slot))
    # The two secondary vtables carry offset-to-top -32 in the file.
    binary = BINARY.read_bytes()
    for base in (0x64D7120, 0x64D7240):
        off = base - 0x2000  # LOAD3: vaddr = file offset + 0x2000
        assert struct.unpack_from("<q", binary, off)[0] == -32, hex(base)


def test_fde_ranges_match_objdump_frames():
    out = subprocess.run(
        ["objdump", "--dwarf=frames", str(BINARY)],
        capture_output=True, text=True, check=True).stdout
    import re
    pcs = {}
    for match in re.finditer(r"FDE cie=[0-9a-f]+ pc=([0-9a-f]+)\.\."
                            r"([0-9a-f]+)", out):
        pcs[int(match.group(1), 16)] = int(match.group(2), 16)
    for _name, start, end, _target in m.FUNCTIONS:
        assert pcs.get(start) == end, hex(start)


def test_cases_tsv_matches():
    rows = (PACKET / "cases.tsv").read_text().splitlines()
    assert rows[0].split("\t") == TSV_COLUMNS
    assert len(rows) == 2401
    generated = {c["index"]: c for c in m.generate_cases()}
    assert len(generated) == 2400
    for line in rows[1:]:
        parts = line.split("\t")
        row = dict(zip(TSV_COLUMNS, parts))
        case = generated[int(row["index"])]
        assert _row(case) == row, row
        assert _expected(case) == case["out"], row


def test_strided_or_multidim_views_refused():
    # Indexing/bytes() compacted a strided key (b"ab" gathered
    # from b"aXbX"), flattened a 2-D one and reversed a reversed
    # one, ordering bytes that are not adjacent in the buffer.
    for view in (memoryview(b"aXbX")[::2],
                 memoryview(b"ba")[::-1],
                 memoryview(b"abcd").cast("B", [2, 2])):
        for call in (lambda: m.compare(view, b"ab"),
                     lambda: m.compare(b"ab", view),
                     lambda: m.reverse_compare(view, b"ab"),
                     lambda: m.compare_without_timestamp(
                         view, False, b"ab", False),
                     lambda: m.reverse_compare_without_timestamp(
                         view, False, b"ab", False),
                     lambda: m.equal_without_timestamp(view, b"ab"),
                     lambda: m.find_short_successor(view),
                     lambda: m.find_shortest_separator(view, b"c"),
                     lambda: m.find_shortest_separator(b"a", view),
                     lambda: m.reverse_find_shortest_separator(
                         view, b"a"),
                     lambda: m.is_same_length_immediate_successor(
                         view, b"ac")):
            try:
                call()
            except ValueError:
                pass
            else:
                raise AssertionError("strided view accepted")
    # Contiguous views keep working.
    assert m.compare(memoryview(b"ab"), b"ab") == 0
    assert m.find_short_successor(memoryview(b"ab")) == b"b"

def test_non_buffer_spellings_refused():
    # bytes() accepted spellings that are not a byte span: an int
    # ordered as zero-filled bytes, a list/tuple of ints as its
    # elements, and a subclass spelled contents it never held
    # through __bytes__/__buffer__, so compare ordered bytes the
    # caller never supplied. A str crashed with TypeError instead
    # of the model's ValueError refusal.
    class BytesLie(bytes):
        def __bytes__(self):
            return b"EVIL"

    class BufferLie(bytearray):
        def __buffer__(self, flags):
            return memoryview(b"EVIL")

    for spelling in (3, [97, 98], (97,), "ab", BytesLie(b"ab"),
                     BufferLie(b"ab")):
        for call in (lambda: m.compare(spelling, b"ab"),
                     lambda: m.compare(b"ab", spelling),
                     lambda: m.reverse_compare(spelling, b"ab"),
                     lambda: m.equal_without_timestamp(spelling, b"ab"),
                     lambda: m.find_short_successor(spelling),
                     lambda: m.find_shortest_separator(spelling, b"c"),
                     lambda: m.is_same_length_immediate_successor(
                         spelling, b"ac")):
            try:
                call()
            except ValueError:
                pass
            else:
                raise AssertionError("non-buffer spelling accepted")
    # Exact buffers keep working.
    assert m.compare(bytearray(b"ab"), b"ab") == 0
    assert m.compare(memoryview(bytearray(b"ab")), b"ab") == 0
    assert m.find_short_successor(bytearray(b"ab")) == b"b"


def test_multibyte_element_views_refused():
    # tobytes() expanded a 16-bit element in native byte order, so
    # array("H", [0x6261]) compared equal to b"ab" though the
    # caller supplied one element, not a two-byte key span.
    from array import array

    for view in (memoryview(array("H", [0x6261])),
                 memoryview(b"abcd").cast("H"),
                 memoryview(array("I", [0x64636261]))):
        for call in (lambda: m.compare(view, b"ab"),
                     lambda: m.compare(b"ab", view),
                     lambda: m.reverse_compare(view, b"ab"),
                     lambda: m.equal_without_timestamp(view, b"ab"),
                     lambda: m.find_short_successor(view),
                     lambda: m.find_shortest_separator(view, b"c"),
                     lambda: m.is_same_length_immediate_successor(
                         view, b"ac")):
            try:
                call()
            except ValueError:
                pass
            else:
                raise AssertionError("multi-byte view accepted")
    # Single-byte views (including signed-byte format) keep working.
    assert m.compare(memoryview(b"ab").cast("b"), b"ab") == 0
    assert m.compare(memoryview(bytearray(b"ab")), b"ab") == 0

def _pinned_constants_refused_1315():
    # FUNCTIONS rebound substituted the comparator body census,
    # RELOCATION_OFFSETS/SOURCE_BODY_SHA256 rebound moved relocation
    # sites and source hashes, VTABLE_SLOTS rebound changed comparator
    # slots, ARTIFACT_SHA256 rebound moved the identity; any name
    # deleted passed unchecked.
    import unittest
    import bytewise_comparator115 as mod
    names = ('ARTIFACT_SHA256', 'CENSUS_PATH', 'FUNCTIONS',
             'RELOCATION_OFFSETS', 'SOURCE_BODY_SHA256', 'VTABLE_SLOTS')
    saved = {name: getattr(mod, name) for name in names}
    def refused():
        try:
            mod.compare(b'abc', b'abd')
        except ValueError as exc:
            assert 'not the pinned value' in str(exc), exc
        else:
            raise AssertionError('tampered constant accepted')
    try:
        for field in names:
            setattr(mod, field, object())
            try:
                refused()
            finally:
                setattr(mod, field, saved[field])
        mod.FUNCTIONS = []
        try:
            refused()
        finally:
            mod.FUNCTIONS = saved['FUNCTIONS']
        del mod.ARTIFACT_SHA256
        try:
            refused()
        finally:
            mod.ARTIFACT_SHA256 = saved['ARTIFACT_SHA256']
    finally:
        for name, value in saved.items():
            setattr(mod, name, value)
    assert mod.compare(b'abc', b'abd') == -1
    assert mod.compare(b'a\x00', b'a\xff') == -255
    assert mod.reverse_compare(b'abc', b'abd') == 1
    assert mod.equal_without_timestamp(b'ab', b'ab') is True
    assert mod.equal_without_timestamp(b'ab', b'ac') is False
    assert mod.find_short_successor(b'ab') == b'b'
    assert len(mod.FUNCTIONS) == 11


class PinnedConstantsRefused1315(unittest.TestCase):
    def test_pinned_constants_refused_1315(self):
        _pinned_constants_refused_1315()
