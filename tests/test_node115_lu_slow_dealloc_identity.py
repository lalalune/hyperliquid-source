#!/usr/bin/env python3
"""Identity tests for tools/node115_lu_slow_dealloc.py.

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
PACKET = ROOT / "research" / "work-items" / "RE-001-node115-lu-slow-dealloc"


def load_tool():
    spec = importlib.util.spec_from_file_location(
        "node115_lu_slow_dealloc",
        ROOT / "tools" / "node115_lu_slow_dealloc.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ins = load_tool()
GOOD = "635c6d0:\tf3 0f 1e fa          \tendbr64"
SR = 0x635C6D0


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
    fde = struct.pack("<IIiI", 12, len(cie) + 4, loc, 5973)
    return cie + fde + b"\x00" * 4


class IdentityTests(unittest.TestCase):
    def test_packet_records_manifest_controls(self):
        raw = (PACKET / "records.json").read_bytes()
        rec = ins._validate_records(ins._read_records(raw))
        self.assertEqual(rec["binary"]["sha256"], ins.EXPECT_SHA)
        self.assertEqual(rec["binary"]["size"], ins.EXPECT_SIZE)
        self.assertEqual(rec["census"]["slow_path"]["direct_e8"], 0)
        self.assertEqual(rec["census"]["slow_path"]["e9"],
                         ["0x635ded0"])
        self.assertEqual(rec["census"]["slow_path"]["got_slots"], 0)
        self.assertEqual(rec["census"]["slow_path"]["lea"], 0)
        self.assertEqual(len(rec["excerpts"]), 3)
        self.assertEqual(rec["slow_path"]["size_bytes"], 5973)
        self.assertEqual(rec["slow_path"]["fde"],
                         "0x635c6d0..0x635de25")
        self.assertEqual(rec["slow_path"]["target"], "0x635c6d0")
        self.assertEqual(rec["relocations_relative"],
                         {"0x64df4a0": "0x635de30",
                          "0x64ffb30": "0x6349380"})
        man = (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8")
        entries = ins._manifest_entries(man)
        self.assertEqual([n for _d, n in entries], ins.MANIFEST_NAMES)
        self.assertEqual(len(entries), 12)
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
        self.assertEqual((total_b, total_s), (668, 146))

    def test_packet_census_controls(self):
        rec = packet_records()
        self.assertEqual(ins.CENSUS[SR][0], [])
        self.assertEqual(
            [int(s, 16) for s in rec["census"]["slow_path"]["e9"]],
            ins.CENSUS[SR][1])
        self.assertEqual(rec["census"]["slow_path"]["direct_e8"], 0)
        self.assertEqual(rec["census"]["slow_path"]["got_slots"], 0)
        self.assertEqual(rec["census"]["slow_path"]["lea"], 0)
        self.assertEqual(
            sum(len(pair[0]) for pair in ins.CENSUS.values()), 0)
        self.assertEqual(
            sum(len(pair[1]) for pair in ins.CENSUS.values()), 1)
        self.assertEqual(len(ins.KEY_CALLS), 4)
        self.assertIn((0x635CE27, 0xE8, 0x63EAD50,
                       "key call to 0x63ead50"), ins.KEY_CALLS)
        self.assertIn((0x635CD7A, 0xE8, 0x63BD6C0,
                       "key call to 0x63bd6c0"), ins.KEY_CALLS)
        self.assertIn((0x635DED0, 0xE9, SR,
                       "key jump to 0x635c6d0"), ins.KEY_CALLS)
        self.assertIn((0x63EAF51, 0xE8, 0x63F17B0,
                       "key call to 0x63f17b0"), ins.KEY_CALLS)
        self.assertEqual(ins.LEAS, [])
        self.assertEqual(ins.RIP_TARGETS,
                         [(0x635CE82, 6, 0x64FFB30,
                           "poison GOT call")])
        self.assertEqual(ins.POISON_SLOT, 0x64FFB30)
        # Key bytes that fall inside an excerpt match its hex.
        for va, hx in ins.KEY_BYTES:
            for name, start, stop, _s in ins.EXCERPTS:
                if start <= va and va + len(hx) // 2 <= stop:
                    claimed = ins._hex_bytes(
                        (PACKET / (name + ".hex")).read_bytes(), name)
                    self.assertEqual(
                        claimed[va - start:va - start + len(hx) // 2]
                        .hex(), hx, hex(va))
        # Excerpts are disjoint, disjoint from prior ranges and
        # inside the slow-path FDE; dispatch starts at its start.
        spans = sorted((s, e) for _n, s, e, _x in ins.EXCERPTS)
        for (_s1, e1), (s2, _e2) in zip(spans, spans[1:]):
            self.assertLessEqual(e1, s2)
        for start, stop in spans:
            for lo, hi in ins.PRIOR_RANGES:
                self.assertTrue(stop <= lo or start >= hi)
        by_name = {n: (s, e) for n, s, e, _x in ins.EXCERPTS}
        self.assertEqual(by_name["dispatch"], (SR, 0x635C886))
        for start, stop in by_name.values():
            self.assertGreaterEqual(start, SR)
            self.assertLessEqual(stop, 0x635DE25)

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
                lambda r: r["census"]["slow_path"].__setitem__(
                    "direct_e8", 0.0),
                lambda r: r["census"]["slow_path"].__setitem__(
                    "got_slots", True),
                lambda r: r["slow_path"].__setitem__(
                    "fde", "0x635c6d0..0x635de26"),
                lambda r: r["census"]["slow_path"]["e9"].__setitem__(
                    0, "0X635DED0"),
                lambda r: r["census"]["slow_path"]["e9"].__setitem__(
                    0, "0x635ded1"),
                lambda r: r.__setitem__("extra", 1),
                lambda r: r["excerpts"][0].__setitem__(
                    "strict_mnemonic_lines", 94),
                lambda r: r["slow_path"].__setitem__(
                    "size_bytes", 5973.0),
                lambda r: r["census"]["slow_path"].__setitem__(
                    "e9", [True]),
                lambda r: r["relocations_relative"].__setitem__(
                    "0x64ffb30", "0x6349381")):
            bad = copy.deepcopy(rec)
            mutate(bad)
            with self.assertRaises(ValueError):
                ins._validate_records(bad)

    def test_mixed_key_mappings(self):
        for bad in ({1: "a", "b": 2},
                    {"excerpts": [{1: "x", "file": "dispatch.hex"}]},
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
                         ("635c6d0", "f3 0f 1e fa", "endbr64", ""))
        self.assertEqual(ins.addr_of(GOOD), SR)
        self.assertEqual(ins.mnemonic_of(GOOD), "endbr64")
        for bad in ("0635c6d0:\tf3 0f 1e fa\tendbr64",
                    "635c6d0: f3 0f 1e fa endbr64",
                    "635c6d0:\tf3 0f 1e fa\tendbr64\n",
                    "635C6D0:\tf3 0f 1e fa \tendbr64",
                    123, None):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    ins.parse_line(bad)
        lines, _strict = ins.objdump_lines(0x635C6D0, 0x635C886)
        with self.assertRaises(ValueError):
            ins._strict_tuples(lines[:-1] + [lines[7]])  # reorder
        with self.assertRaises(ValueError):
            ins._strict_tuples(lines[7:9] + lines[10:])  # gap
        with self.assertRaises(ValueError):
            ins._strict_tuples(lines + [lines[-1]])  # duplicate
        with self.assertRaises(ValueError):
            ins._strict_tuples([GOOD, " 635c6d5:\t00 00 "])

    def test_objdump_range_identity(self):
        for args in ((True, 0x635C886), (0x635C6D0, "x"),
                     (0x635C886, 0x635C6D0), (SR, 0x635C887),
                     (SR, SR + 1)):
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
        lea[j:j + 3] = bytes([0x49, 0x8D, 0x05])
        lea[j + 3:j + 7] = struct.pack(
            "<i", SR - (text_addr + j + 7))
        lea[-3:] = bytes([0x4D, 0x8D, 0x3D])
        self.assertEqual(ins._scan_lea(bytes(lea), text_addr, SR),
                         [text_addr + j])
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
            [(SR, SR + 5973)])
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
                     (SR, -1), ("0x635c6d0", 1)):
            with self.assertRaises((TypeError, ValueError)):
                ins.read_va(*args)
        self.assertEqual(ins.va_to_off(SR), SR - 0x1000)
        for bad_va in (True, 1.5, "0x635c6d0", 0xFFF, None):
            with self.assertRaises((TypeError, ValueError)):
                ins.va_to_off(bad_va)
        # Merged text_bytes() shape: exact int va/n, va below
        # 0x1000 and negative n refused (n == 0 stays allowed).
        data = bytes(range(256)) * 20
        self.assertEqual(ins.text_bytes(data, 0x1000, 4), data[0:4])
        self.assertEqual(ins.text_bytes(data, 0x1000, 0), b"")
        for args in ((True, 4), (4096.0, 4), ("4096", 4),
                     (None, 4), (0x1000, True), (0x1000, 4.0),
                     (0x1000, "4")):
            with self.assertRaisesRegex(TypeError, "exact int va"):
                ins.text_bytes(data, *args)
        for args in ((0, 4), (0xFFF, 4), (-1, 4), (0x1000, -1)):
            with self.assertRaises(ValueError):
                ins.text_bytes(data, *args)
        # parse_rela_relative identity: exact image, RELATIVE rows
        # only, duplicate r_offset refused instead of overwritten.
        rela = struct.pack("<QQq", 0x64FFB30, 8, 0x6349380)
        rela += struct.pack("<QQq", 0x64DF4A0, 8, 0x635DE30)
        rela += struct.pack("<QQq", 0x1234, 7, 0x5678)
        image = synthetic_elf(b"", rela)
        self.assertEqual(ins.parse_rela_relative(image),
                         {0x64FFB30: 0x6349380,
                          0x64DF4A0: 0x635DE30})
        dup = synthetic_elf(b"", rela + struct.pack(
            "<QQq", 0x64FFB30, 8, 0x6349381))
        with self.assertRaises(ValueError):
            ins.parse_rela_relative(dup)
        for bad in ("x", 123, None, image[:40]):
            with self.assertRaises(ValueError):
                ins.parse_rela_relative(bad)
        # Merged check() shape: exact int va, non-empty exact
        # bytes want, exact str label.
        for args in ((True, b"\xc3", "ret"), (SR, b"", "ret"),
                     (SR, "c3", "ret"), (SR, b"\xc3", 123),
                     (SR, bytearray(b"\xc3"), "ret")):
            with self.assertRaises(TypeError):
                ins.check(*args, data=b"\x00" * 0x100)
        image = b"\x00" * 0x1000 + b"\xf3\x0f\x1e\xfa"
        self.assertEqual(ins.read_at(image, 0x2000, 4),
                         b"\xf3\x0f\x1e\xfa")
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
        # dispatch tiles exactly (including its continuation
        # lines); dropping/reordering a line or truncating the
        # hex claim is refused.
        lines, strict = ins.objdump_lines(0x635C6D0, 0x635C886)
        self.assertEqual(strict, 95)
        claimed = ins._hex_bytes(
            (PACKET / "dispatch.hex").read_bytes(), "dispatch.hex")
        rows = ins._exhibit_tuples(lines, 0x635C6D0, 0x635C886,
                                   claimed)
        self.assertEqual(len(rows), 95)
        self.assertEqual(rows[0][1], "f3 0f 1e fa")
        with self.assertRaises(ValueError):
            ins._exhibit_tuples(lines[:7] + lines[8:], 0x635C6D0,
                                0x635C886, claimed)
        with self.assertRaises(ValueError):
            ins._exhibit_tuples(
                lines[:7] + [lines[8], lines[7]] + lines[9:],
                0x635C6D0, 0x635C886, claimed)
        with self.assertRaises(ValueError):
            ins._exhibit_tuples(lines, 0x635C6D0, 0x635C886,
                                claimed[:-1])
        with self.assertRaises(ValueError):
            ins._exhibit_tuples(
                [l.replace("	f3", "	f4", 1) for l in lines],
                0x635C6D0, 0x635C886, claimed)

    def test_key_tables_controls(self):
        self.assertEqual(len(ins.KEY_BYTES), 22)
        self.assertEqual(len(ins.KEY_CALLS), 4)
        self.assertEqual(len(ins.RIP_TARGETS), 1)
        self.assertEqual(len(ins.LEAS), 0)
        self.assertEqual(len(ins.FDES), 1)
        self.assertEqual(len(ins.PRIOR_RANGES), 11)
        self.assertIn((0x635C6D0, "f30f1efa"), ins.KEY_BYTES)
        self.assertEqual(
            sum(stop - start for _n, start, stop, _s in ins.EXCERPTS),
            668)

    def test_fde_identity(self):
        raw = b"\x90" * 5973
        self.assertEqual(ins._fde_identity(raw), raw)
        self.assertEqual(ins._fde_identity(bytearray(raw)), raw)
        for bad in (raw[:-1], raw + b"\x90", "x" * 5973, 123,
                    b"\x0f\x05" + raw[2:],
                    raw[:5971] + b"\x0f\x05"):
            with self.assertRaises(ValueError):
                ins._fde_identity(bad)
        # The synthetic image has no slow-path FDE range in .text.
        with self.assertRaises(ValueError):
            ins.check_fde_bytes(synthetic_elf())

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
        self.assertEqual(rec["slow_path"]["size_bytes"], 5973)
        self.assertEqual(rec["census"]["slow_path"]["direct_e8"], 0)
        with self.assertRaises(ValueError):
            ins._parse_json(b'{"a":1,"a":1}', "records", exact=True)
        self.assertEqual(
            json.loads(json.dumps(rec))["slow_path"]
            ["strict_mnemonic_lines"], 1220)


if __name__ == "__main__":
    unittest.main()
