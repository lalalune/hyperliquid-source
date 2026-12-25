#!/usr/bin/env python3
"""Identity tests for tools/node115_lu_classinsert.py.

Positive controls recompute the packet exhibits/records/MANIFEST
without the 105MB binary; tamper controls refuse the spellings the
old loose reader aliased (duplicate keys, NaN, float/bool counts,
mixed-key mappings, non-tiling objdump lines, symlinked paths,
truthy verdicts, extra CLI arguments).
"""
import copy
import hashlib
import importlib.util
import json
import os
import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(os.path.abspath(__file__)).parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-001-node115-lu-classinsert"


def load_tool():
    spec = importlib.util.spec_from_file_location(
        "node115_lu_classinsert",
        ROOT / "tools" / "node115_lu_classinsert.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ins = load_tool()
GOOD = " 63b99d0:\tf3 0f 1e fa          \tendbr64"
SR = 0x63B99D0


def packet_records():
    return ins._read_records((PACKET / "records.json").read_bytes())


def synthetic_elf(eh=b"", rela=b"", machine=62):
    shstr = b"\x00.text\x00.eh_frame\x00.rela.dyn\x00.shstrtab\x00"
    data = bytearray(0x2000)
    data[0x1000:0x1005] = b"\xf3\x0f\x1e\xfa\xc3"
    data[0x1800:0x1800 + len(eh)] = eh
    data[0x1900:0x1900 + len(rela)] = rela
    data[0x1A00:0x1A00 + len(shstr)] = shstr
    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    data[:64] = struct.pack(
        "<16sHHIQQQIHHHHHH", ident, 2, machine, 1, 0, 0, 0x1B00, 0,
        64, 0, 0, 64, 5, 4)
    secs = [
        (0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
        (1, 1, 6, 0x2000, 0x1000, 0x100, 0, 0, 16, 0),
        (7, 1, 2, 0x401800, 0x1800, len(eh), 0, 0, 8, 0),
        (17, 4, 2, 0x401900, 0x1900, len(rela), 0, 0, 8, 24),
        (27, 3, 0, 0, 0x1A00, len(shstr), 0, 0, 1, 0),
    ]
    for i, sec in enumerate(secs):
        data[0x1B00 + i * 64:0x1B00 + (i + 1) * 64] = struct.pack(
            "<IIQQQQIIQQ", *sec)
    return bytes(data)


def synthetic_eh_frame():
    cie_body = bytes([1]) + b"zR\x00" + bytes([4, 0x78, 16, 1, 0x1B])
    cie_len = 4 + len(cie_body)
    cie_len += -cie_len % 4
    cie = struct.pack("<II", cie_len, 0) + cie_body
    cie += b"\x00" * (4 + cie_len - len(cie))
    field = len(cie) + 8
    loc = SR - (0x401800 + field)
    fde = struct.pack("<IIiI", 12, len(cie) + 4, loc, 828)
    return cie + fde + b"\x00" * 4


class IdentityTests(unittest.TestCase):
    def test_packet_records_manifest_controls(self):
            raw = (PACKET / "records.json").read_bytes()
            rec = ins._validate_records(ins._read_records(raw))
            self.assertEqual(rec["target"]["sha256"], ins.EXPECT_SHA)
            self.assertEqual(rec["target"]["size"], ins.EXPECT_SIZE)
            self.assertEqual(rec["census"], {"E8": [],
                                             "E9": ["0x63d88a3"],
                                             "GOT": [], "LEA": [],
                                             "rela_dyn_entries": 60723})
            self.assertEqual(rec["fde"], {"start": "0x63b99d0",
                                          "end": "0x63b9d0c",
                                          "rets": ["0x63b9a4c",
                                                   "0x63b9cd7"]})
            self.assertEqual(sorted(rec["exhibits"]),
                             ["tl_cmp", "tl_entry", "tl_insert",
                              "tl_loop", "tl_min", "tl_step"])
            for name, start, stop, strict in ins.EXCERPTS:
                entry = rec["exhibits"][name]
                self.assertEqual(entry["bytes"], stop - start, name)
                self.assertEqual(entry["range"],
                                 [hex(start), hex(stop)], name)
                self.assertEqual(entry["strict"], strict, name)
            man = (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8")
            entries = ins._manifest_entries(man)
            self.assertEqual([n for _d, n in entries], ins.MANIFEST_NAMES)
            self.assertEqual(len(entries), 18)
            for digest, name in entries:
                path = Path(os.path.normpath(PACKET / name))
                self.assertEqual(
                    hashlib.sha256(path.read_bytes()).hexdigest(), digest,
                    name)
            ins.check_manifest()

    def test_packet_exhibits_recompute(self):
        total_b = total_s = 0
        for name, start, stop, strict in ins.EXCERPTS:
            lines, got = ins.objdump_lines(start, stop)
            self.assertEqual(got, strict, name)
            self.assertEqual(
                ins.strict_count(PACKET / (name + ".objdump.txt")),
                strict, name)
            self.assertEqual(
                lines, (PACKET / (name + ".objdump.txt"))
                .read_text(encoding="utf-8").splitlines(), name)
            claimed = ins._hex_bytes(
                (PACKET / (name + ".hex")).read_bytes(), name)
            self.assertEqual(len(claimed), stop - start, name)
            strict_rows = ins._exhibit_tuples(lines, start, stop,
                                              claimed)
            self.assertEqual(len(strict_rows), strict, name)
            for addr_text, byte_text, _mn, _op in strict_rows:
                addr = int(addr_text, 16)
                shown = bytes.fromhex(byte_text.replace(" ", ""))
                self.assertEqual(
                    claimed[addr - start:addr - start + len(shown)],
                    shown, name)
            total_b += stop - start
            total_s += strict
        self.assertEqual((total_b, total_s), (313, 88))

    def test_packet_census_controls(self):
            rec = packet_records()
            self.assertEqual(sorted(ins.CENSUS), [ins.FDE_START])
            self.assertEqual(ins.CENSUS[ins.FDE_START],
                             ([], [0x63D88A3]))
            self.assertEqual(rec["census"]["E9"], ["0x63d88a3"])
            self.assertEqual(ins.KEY_CALLS,
                             [(0x63D88A3, 0xE9, ins.FDE_START,
                               "tail jump")])
            self.assertEqual(ins.RET_SITES, (0x63B9A4C, 0x63B9CD7))
            self.assertEqual(ins.FDE_END - ins.FDE_START, 828)
            # Key bytes that fall inside an exhibit match its hex.
            for va, hx in ins.KEY_BYTES:
                for name, start, stop, _s in ins.EXCERPTS:
                    if start <= va and va + len(hx) // 2 <= stop:
                        claimed = ins._hex_bytes(
                            (PACKET / (name + ".hex")).read_bytes(), name)
                        self.assertEqual(
                            claimed[va - start:va - start + len(hx) // 2]
                            .hex(), hx, hex(va))
            # Exhibits are pairwise disjoint (adjacent may touch)
            # and inside the FDE.
            spans = sorted((s, e) for _n, s, e, _x in ins.EXCERPTS)
            for (_s1, e1), (s2, _e2) in zip(spans, spans[1:]):
                self.assertLessEqual(e1, s2)
            for start, stop in spans:
                self.assertLessEqual(ins.FDE_START, start)
                self.assertLessEqual(stop, ins.FDE_END)
            by_name = {n: (s, e) for n, s, e, _x in ins.EXCERPTS}
            self.assertEqual(by_name["tl_entry"], (SR, 0x63B99F5))
            self.assertEqual(by_name["tl_insert"],
                             (0x63B9A1E, 0x63B9A4D))
            self.assertEqual(by_name["tl_step"],
                             (0x63B9B10, 0x63B9B8A))
            # Exhibit jump targets are internal to the FDE and the
            # only exhibit rets are the two recorded sites.
            for name, start, stop, _s in ins.EXCERPTS:
                lines, _got = ins.objdump_lines(start, stop)
                claimed = ins._hex_bytes(
                    (PACKET / (name + ".hex")).read_bytes(), name)
                for addr_text, _b, mnemonic, operands in \
                        ins._exhibit_tuples(lines, start, stop, claimed):
                    if mnemonic.startswith("j"):
                        target = int(operands.split(" ", 1)[0], 16)
                        self.assertTrue(
                            ins.FDE_START <= target < ins.FDE_END,
                            (name, addr_text))
                    self.assertNotIn(mnemonic, ("call", "callq"), name)

    def test_records_reader_tamper(self):
            for raw in (b'{"a":1,"a":2}', b'{"a":NaN}',
                        b'{"a":Infinity}', b'{"a":false}', b'{"a":3.0}',
                        b'{"a":null}', b'[1,2]',
                        b'{"a":1} trailing'):
                with self.subTest(raw=raw):
                    with self.assertRaises(ValueError):
                        ins._read_records(raw)
            self.assertEqual(ins._read_records(b'{"a":3}'), {"a": 3})
            rec = packet_records()
            for mutate in (
                    lambda r: r["census"].__setitem__("E9", []),
                    lambda r: r["census"].__setitem__(
                        "E9", ["0X63D88A3"]),
                    lambda r: r["census"].__setitem__(
                        "rela_dyn_entries", 60723.0),
                    lambda r: r["exhibits"]["tl_entry"].__setitem__(
                        "bytes", 37.0),
                    lambda r: r["exhibits"]["tl_step"].__setitem__(
                        "strict", True),
                    lambda r: r["fde"].__setitem__("end", "0x63b9d0d"),
                    lambda r: r.__setitem__("extra", 1),
                    lambda r: r["target"].__setitem__("size", None)):
                bad = copy.deepcopy(rec)
                mutate(bad)
                with self.assertRaises(ValueError):
                    ins._validate_records(bad)

    def test_mixed_key_mappings(self):
        for bad in ({1: "a", "b": 2},
                    {"exhibits": [{1: "x", "file": "tl_entry.hex"}]},
                    {"outer": {"a": 1, 2: "b"}},
                    {"census": [{1: 2, "a": 3}]}):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    ins._validate_records(bad)
                with self.assertRaises(ValueError):
                    ins._json_value(bad, "records", True,
                                    frozenset(), 0)
                with self.assertRaises(ValueError):
                    ins._exact_keys(bad, ["a", "b"], "table")
        ins._exact_keys({"b": 2, "a": 1}, ["a", "b"], "table")

    def test_manifest_tamper(self):
        good = (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8")
        lines = good.splitlines()
        for bad in (good.rstrip("\n"), good + "\n",
                    "\n".join(lines + [lines[0]]) + "\n",
                    good.replace("README.md", "../README.md", 1),
                    good.replace(lines[0][:8], lines[0][:8].upper(), 1),
                    good.replace("  README.md", " README.md", 1)):
            with self.subTest(bad=bad[:40]):
                with self.assertRaises(ValueError):
                    ins._manifest_entries(bad)

    def test_hex_exhibit_identity(self):
        self.assertEqual(ins._hex_bytes(b"f30f1efa\n"),
                         b"\xf3\x0f\x1e\xfa")
        for raw in (b"F30F\n", b"f30f extra\n", b"f3 0f 1e fa\n",
                    b"f30f", b"f30\n", b"f30f\n\n",
                    b"ab" * 32 + b"\n" + b"cd\n",  # re-wrapped
                    b"", "f30f\n", 123):
            with self.subTest(raw=raw):
                with self.assertRaises(ValueError):
                    ins._hex_bytes(raw)

    def test_insn_line_identity(self):
            self.assertEqual(ins.parse_line(GOOD),
                             ("63b99d0", "f3 0f 1e fa", "endbr64", ""))
            self.assertEqual(ins.addr_of(GOOD), SR)
            self.assertEqual(ins.mnemonic_of(GOOD), "endbr64")
            for bad in ("063b99d0:\tf3 0f 1e fa\tendbr64",
                        "63b99d0: f3 0f 1e fa endbr64",
                        GOOD + "\n",
                        "63B99D0:\tf3 0f 1e fa \tendbr64",
                        123, None):
                with self.subTest(bad=bad):
                    with self.assertRaises(ValueError):
                        ins.parse_line(bad)
            lines, _strict = ins.objdump_lines(SR, 0x63B99F5)
            first = next(i for i, l in enumerate(lines)
                         if ins.parse_line(l) is not None)
            with self.assertRaises(ValueError):
                ins._strict_tuples(lines[:-1] + [lines[first]])  # reorder
            with self.assertRaises(ValueError):
                ins._strict_tuples(lines[first:first + 2]
                                   + lines[first + 3:])  # gap
            with self.assertRaises(ValueError):
                ins._strict_tuples(lines + [lines[-1]])  # duplicate
            with self.assertRaises(ValueError):
                ins._strict_tuples([GOOD, " 63b99d5:\t00 00 "])

    def test_objdump_range_identity(self):
        for args in ((True, 0x63B99F5), (SR, "x"),
                     (0x63B99F5, SR), (SR, 0x63B99F6),
                     (SR, SR + 1), (ins.FDE_START, ins.FDE_END - 1)):
            with self.subTest(args=args):
                with self.assertRaises((TypeError, ValueError)):
                    ins.objdump_lines(*args)

    def test_scan_targets_identity(self):
        text_addr = 0x63B0000
        data = bytearray(0x100)
        i = 0x40
        rel = SR - (text_addr + i + 5)
        data[i] = 0xE8
        data[i + 1:i + 5] = struct.pack("<i", rel)
        data[-2] = 0xE8  # truncated tail candidate: no struct.error
        self.assertEqual(
            ins.scan_targets(bytes(data), text_addr, 0xE8, SR),
            [text_addr + i])
        self.assertEqual(
            ins.scan_targets(bytearray(data), text_addr, 0xE9, SR),
            [])
        lea = bytearray(0x100)
        j = 0x20
        lea[j:j + 3] = bytes([0x48, 0x8D, 0x05])
        lea[j + 3:j + 7] = struct.pack(
            "<i", SR - (text_addr + j + 7))
        lea[-3:] = bytes([0x49, 0x8D, 0x3D])
        self.assertEqual(ins._scan_lea(bytes(lea), text_addr, SR),
                         [text_addr + j])
        # REX 48 and 4c are the original census semantics; both
        # forms are counted, REX 49 is not.
        lea[j] = 0x4C
        self.assertEqual(ins._scan_lea(bytes(lea), text_addr, SR),
                         [text_addr + j])
        lea[j] = 0x49
        self.assertEqual(ins._scan_lea(bytes(lea), text_addr, SR), [])
        for bad_data, bad_op in ((bytes(data), True),
                                 (bytes(data), 0x90),
                                 ("e8", 0xE8), (123, 0xE8)):
            with self.assertRaises(ValueError):
                ins.scan_targets(bad_data, text_addr, bad_op, SR)
        with self.assertRaises(ValueError):
            ins.scan_targets(bytes(data), True, 0xE8, SR)
        with self.assertRaises(ValueError):
            ins.scan_targets(bytes(data), text_addr, 0xE8, "sr")

    def test_metaclass_eq_identity(self):
        class LyingMeta(type):
            def __eq__(cls, other):
                return True

        class Fake(metaclass=LyingMeta):
            pass

        class BytesSub(bytes):
            pass

        for bad in (Fake(), BytesSub(b"x"), "x", 123, None):
            with self.assertRaises(ValueError):
                ins._data(bad, "image")
        self.assertEqual(ins._data(bytearray(b"x")), b"x")

    def test_elf_and_eh_frame_identity(self):
        eh = synthetic_eh_frame()
        rela = struct.pack("<QQq", 0x1234, 7, 0x5678)
        rela += struct.pack("<QQq", 0x9ABC, 8, -4)
        data = synthetic_elf(eh, rela)
        sections = ins._sections(data)
        self.assertEqual(sections[".text"][:3], (0x2000, 0x1000, 0x100))
        self.assertEqual(ins.parse_sections(data),
                         {".text": (0x2000, 0x1000, 0x100),
                          ".rela.dyn": (0x401900, 0x1900, len(rela))})
        self.assertEqual(
            ins.parse_eh_frame(eh, 0x401800),
            [(SR, SR + 828)])
        self.assertEqual(ins._rela_entries(data),
                         [(0x1234, 7, 0x5678), (0x9ABC, 8, -4)])
        self.assertEqual(ins._read_va_from(data, 0x2000, 5),
                         b"\xf3\x0f\x1e\xfa\xc3")
        for bad in (data[:40], b"\x7fELF" + data[4:40],
                    synthetic_elf(eh, rela, machine=0x28),
                    data[:0x1B00]):
            with self.assertRaises(ValueError):
                ins._sections(bad)
        with self.assertRaises(ValueError):
            ins._read_va_from(data, 0x20FE, 4)  # escapes .text
        with self.assertRaises(ValueError):
            ins.parse_eh_frame(eh[:-6], 0x401800)  # truncated FDE
        bad_cie = bytearray(eh)
        bad_cie[-16:-12] = struct.pack("<I", 9999)  # unknown CIE ref
        with self.assertRaises(ValueError):
            ins.parse_eh_frame(bytes(bad_cie), 0x401800)

    def test_read_file_symlink_refusal(self):
        with tempfile.TemporaryDirectory() as tmp:
            real = Path(tmp) / "real.txt"
            real.write_bytes(b"packet")
            self.assertEqual(ins._read_file(real), b"packet")
            link = Path(tmp) / "link.txt"
            os.symlink(real, link)
            with self.assertRaises(ValueError):
                ins._read_file(link)
            with self.assertRaises(ValueError):
                ins.strict_count(link)
            sub = Path(tmp) / "sub"
            sub.mkdir()
            (sub / "f.txt").write_bytes(b"x")
            dir_link = Path(tmp) / "dirlink"
            os.symlink(sub, dir_link)
            with self.assertRaises(ValueError):
                ins._read_file(dir_link / "f.txt")
            with self.assertRaises(ValueError):
                ins._read_file(Path(tmp) / "missing.txt")
            with self.assertRaises(ValueError):
                ins._read_file(sub)

    def test_verdict_and_entry_identity(self):
            ins._require(True, "positive control")
            for cond, msg in ((1, "x"), ("false", "x"), (True, 123),
                              (None, "x")):
                with self.assertRaises(ValueError):
                    ins._require(cond, msg)
            for msg in (123, None, b"x", ["x"]):
                with self.assertRaises(ValueError):
                    ins.fail(msg)
            with self.assertRaises(SystemExit):
                ins.fail("checked fact")
            for args in ((True, 1), (SR, True), (SR, 0),
                         (SR, -1), ("0x63b99d0", 1)):
                with self.assertRaises((TypeError, ValueError)):
                    ins.read_va(*args)
            # Merged check(cond, msg) shape: exact bool condition
            # and exact str message; a false fact is recorded.
            for cond, msg in ((1, "x"), (0, "x"), ("false", "x"),
                              ("", "x"), (None, "x"), ([1], "x"),
                              (True, 123), (True, None), (True, b"x")):
                with self.assertRaisesRegex(
                        TypeError,
                        "exact bool condition and str message"):
                    ins.check(cond, msg)
            before = len(ins.failures)
            ins.check(True, "checked fact")
            self.assertEqual(len(ins.failures), before)
            ins.check(False, "recorded fact")
            self.assertEqual(ins.failures[-1], "recorded fact")
            del ins.failures[before:]
            # Merged off(va) shape: exact int va (bool aliased 1),
            # va below 0x1000 refused instead of a negative
            # tail-slice offset.
            self.assertEqual(ins.off(0x1000), 0)
            self.assertEqual(ins.off(SR), SR - 0x1000)
            for bad_va in (True, 4096.0, "0x1000", None):
                with self.assertRaisesRegex(TypeError, "exact int va"):
                    ins.off(bad_va)
            for bad_va in (0, 0x800, 0xFFF):
                with self.assertRaisesRegex(ValueError, "below 0x1000"):
                    ins.off(bad_va)
            # parse_rela_relative identity: exact image, RELATIVE rows
            # only, duplicate r_offset refused instead of overwritten.
            rela = struct.pack("<QQq", 0x64E7338, 8, 0x4FAC710)
            rela += struct.pack("<QQq", 0x64E7290, 8, 0x4FB52E0)
            rela += struct.pack("<QQq", 0x1234, 7, 0x5678)
            image = synthetic_elf(b"", rela)
            self.assertEqual(ins.parse_rela_relative(image),
                             {0x64E7338: 0x4FAC710,
                              0x64E7290: 0x4FB52E0})
            dup = synthetic_elf(b"", rela + struct.pack(
                "<QQq", 0x64E7338, 8, 0x4FAC711))
            with self.assertRaises(ValueError):
                ins.parse_rela_relative(dup)
            for bad in ("x", 123, None, image[:40]):
                with self.assertRaises(ValueError):
                    ins.parse_rela_relative(bad)
            image = b"\x00" * 0x1000 + b"\x41\x57\x41\x56"
            self.assertEqual(ins.read_at(image, 0x2000, 4),
                             b"\x41\x57\x41\x56")
            for bad in ((image, True, 1), (image, 0x2000, True),
                        (image, 0x2000, 0), (image, 0xFFF, 1),
                        (image, 0x2000, 5), ("x" * 0x1004, 0x2000, 1),
                        (None, 0x2000, 1)):
                with self.assertRaises((TypeError, ValueError)):
                    ins.read_at(*bad)
            self.assertEqual(ins.main(["--bogus"]), 2)
            self.assertEqual(ins.main("x"), 2)
            self.assertEqual(ins.main([1]), 2)

    def test_tables_identity(self):
        ins._validate_tables()
        saved = ins.KEY_BYTES
        try:
            ins.KEY_BYTES = saved + [saved[0]]
            with self.assertRaises(ValueError):
                ins._validate_tables()
        finally:
            ins.KEY_BYTES = saved
        saved = ins.KEY_CALLS
        try:
            ins.KEY_CALLS = saved[:-1] + [
                (saved[-1][0], saved[-1][1], saved[-1][2] + 1,
                 saved[-1][3])]
            with self.assertRaises(ValueError):
                ins._validate_tables()
        finally:
            ins.KEY_CALLS = saved
        ins._validate_tables()

    def test_exhibit_tiling_identity(self):
            # tl_entry tiles exactly (continuation byte line
            # included); dropping/reordering a line or truncating
            # the hex claim is refused.
            lines, strict = ins.objdump_lines(SR, 0x63B99F5)
            self.assertEqual(strict, 11)
            claimed = ins._hex_bytes(
                (PACKET / "tl_entry.hex").read_bytes(), "tl_entry.hex")
            rows = ins._exhibit_tuples(lines, SR, 0x63B99F5, claimed)
            self.assertEqual(len(rows), 11)
            self.assertEqual(rows[0][1], "f3 0f 1e fa")
            first = next(i for i, l in enumerate(lines)
                         if ins.parse_line(l) is not None)
            with self.assertRaises(ValueError):
                ins._exhibit_tuples(lines[:first + 1] + lines[first + 2:],
                                    SR, 0x63B99F5, claimed)
            with self.assertRaises(ValueError):
                ins._exhibit_tuples(
                    lines[:first] + [lines[first + 1], lines[first]]
                    + lines[first + 2:],
                    SR, 0x63B99F5, claimed)
            with self.assertRaises(ValueError):
                ins._exhibit_tuples(lines, SR, 0x63B99F5,
                                    claimed[:-1])
            with self.assertRaises(ValueError):
                ins._exhibit_tuples(
                    [l.replace("\tf3", "\tf4", 1) for l in lines],
                    SR, 0x63B99F5, claimed)

    def test_key_tables_controls(self):
            self.assertEqual(len(ins.KEY_BYTES), 12)
            self.assertEqual(len(ins.KEY_CALLS), 1)
            self.assertEqual(len(ins.MANIFEST_NAMES), 18)
            self.assertIn((SR, "f30f1efa"), ins.KEY_BYTES)
            self.assertIn((0x63B9A4C, "c3"), ins.KEY_BYTES)
            self.assertIn((0x63B9CD7, "c3"), ins.KEY_BYTES)
            self.assertEqual(
                sum(stop - start for _n, start, stop, _s in ins.EXCERPTS),
                313)

    def test_neighbour_and_fde_identity(self):
            # Neighbour claimed ranges: exact extraction, malformed
            # claimed ranges refused instead of silently skipped.
            good = {"exhibits": {"a": {"range": ["0x1000", "0x1010"]},
                                 "b": {"bytes": 3}}}
            self.assertEqual(ins._neighbour_ranges(good, "x"),
                             [(0x1000, 0x1010)])
            listed = {"exhibits": [{"range": [0x2000, 0x2010]}]}
            self.assertEqual(ins._neighbour_ranges(listed, "x"),
                             [(0x2000, 0x2010)])
            spelled = {"exhibits": [{"range": "0x3000..0x3010"}]}
            self.assertEqual(ins._neighbour_ranges(spelled, "x"),
                             [(0x3000, 0x3010)])
            self.assertEqual(ins._neighbour_ranges({}, "x"), [])
            self.assertEqual(ins._neighbour_ranges([], "x"), [])
            for bad in ({"exhibits": {"a": {"range": ["0x1010",
                                                       "0x1000"]}}},
                        {"exhibits": {"a": {"range": ["0X1000",
                                                       "0x1010"]}}},
                        {"exhibits": {"a": {"range": [True, "0x1010"]}}},
                        {"exhibits": {"a": {"range": ["0x1000"]}}},
                        {"exhibits": {"a": {"range": "0x1000-0x1010"}}},
                        {"exhibits": {"a": {"range": "0x1010..0x1000"}}},
                        {"exhibits": {"a": {"range": "0x1000..1010"}}},
                        {"exhibits": {"a": {
                            "range": "0x1000..0x1010..0x1020"}}}):
                with self.assertRaises(ValueError):
                    ins._neighbour_ranges(bad, "x")
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                items = root / "research" / "work-items"
                (items / "RE-001-other").mkdir(parents=True)
                (items / "RE-001-other" / "records.json").write_text(
                    json.dumps({"exhibits": {
                        "a": {"range": ["0x1000", "0x1010"]}}}))
                (items / "RE-001-empty").mkdir()
                self.assertEqual(ins.check_neighbours(root), 1)
                (items / "RE-001-other" / "records.json").write_text(
                    json.dumps({"exhibits": {
                        "a": {"range": [hex(SR), hex(SR + 0x10)]}}}))
                with self.assertRaises(SystemExit):
                    ins.check_neighbours(root)
                # Another packet's recorded bytes and wide integers do not
                # stop the scan; its string-spelled ranges are compared.
                recorded = {"fragment": "\rtimer error: ",
                            "slot": (1 << 256) - 1}
                (items / "RE-001-other" / "records.json").write_text(
                    json.dumps(dict(recorded, exhibits=[
                        {"range": "0x1000..0x1010"}])))
                self.assertEqual(ins.check_neighbours(root), 1)
                (items / "RE-001-other" / "records.json").write_text(
                    json.dumps(dict(recorded, exhibits=[
                        {"range": "%#x..%#x" % (SR + 4, SR + 5)}])))
                with self.assertRaises(SystemExit):
                    ins.check_neighbours(root)
                for own in recorded.values():
                    with self.assertRaises(ValueError):
                        ins._json_value(own, "records.json", True,
                                        frozenset(), 0)
                (items / "RE-001-other" / "records.json").write_text(
                    '{"exhibits": {"a": {"range": ["0x1000",'
                    ' "0x1010"]}, "a": {}}}')
                with self.assertRaises(ValueError):
                    ins.check_neighbours(root)
            # FDE row extraction over tiled exhibit lines: rets,
            # calls and jump targets are read exactly.
            lines, _strict = ins.objdump_lines(0x63B9A1E, 0x63B9A4D)
            claimed = ins._hex_bytes(
                (PACKET / "tl_insert.hex").read_bytes(), "tl_insert.hex")
            rows = ins._exhibit_tuples(lines, 0x63B9A1E, 0x63B9A4D,
                                       claimed)
            rets = [int(a, 16) for a, _b, mn, _op in rows
                    if mn == "ret"]
            self.assertEqual(rets, [0x63B9A4C])
            self.assertEqual([mn for _a, _b, mn, _op in rows
                              if mn in ("call", "callq")], [])

    def test_main_without_binary_fails_closed(self):
        if (ROOT / "artifacts" / "node" / "115" / "hl-node").exists():
            self.skipTest("binary present")
        self.assertEqual(ins.main(()), 1)

    def test_import_mutates_nothing(self):
        env_before = dict(os.environ)
        path_before = list(sys.path)
        load_tool()
        self.assertEqual(dict(os.environ), env_before)
        self.assertEqual(list(sys.path), path_before)

    def test_records_json_roundtrip_spelling(self):
            rec = packet_records()
            self.assertEqual(rec["census"]["E9"], ["0x63d88a3"])
            self.assertEqual(rec["census"]["E8"], [])
            with self.assertRaises(ValueError):
                ins._parse_json(b'{"a":1,"a":1}', "records", exact=True)
            self.assertEqual(
                json.loads(json.dumps(rec))["exhibits"]["tl_entry"]
                ["bytes"], 37)


if __name__ == "__main__":
    unittest.main()
