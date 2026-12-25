#!/usr/bin/env python3
"""Identity tests for tools/node115_lu_flag_completion.py.

Positive controls recompute the packet exhibits/records/MANIFEST
without the 105MB binary; tamper controls refuse the spellings the
old loose reader aliased (duplicate keys, NaN, float/bool counts,
mixed-key mappings, non-tiling objdump lines, symlinked paths,
truthy verdicts, re-spelled hex).
"""
import contextlib
import copy
import hashlib
import importlib.util
import io
import json
import os
import shutil
import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(os.path.abspath(__file__)).parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-001-node115-lu-flag-completion"


def load_tool():
    spec = importlib.util.spec_from_file_location(
        "node115_lu_flag_completion",
        ROOT / "tools" / "node115_lu_flag_completion.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ins = load_tool()
FLAG = ins.HELPERS[0]
COMP = ins.HELPERS[1]
GOOD = " 4da86a0:\t55                   \tpush   %rbp"


def packet_records():
    return ins._read_records((PACKET / "records.json").read_bytes())


def synthetic_elf(eh=b"", rela=b"", machine=62):
    names = ["", ".text", ".eh_frame", ".rela.dyn", ".rodata",
             ".dynsym", ".dynstr", ".shstrtab"]
    shstr = b""
    offsets = {}
    for name in names:
        offsets[name] = len(shstr)
        shstr += name.encode() + b"\x00"
    dynstr = b"\x00memmove\x00"
    dynsym = bytes(24) + struct.pack("<IBBHQQ", 1, 0x12, 0, 0, 0, 0)
    data = bytearray(0x3000)
    data[0x1000:0x1005] = b"\x55\x48\x89\xfd\xc3"
    data[0x1800:0x1800 + len(eh)] = eh
    data[0x1900:0x1900 + len(rela)] = rela
    data[0x1A00:0x1A00 + 20] = b"occupied entry index"
    data[0x1B00:0x1B00 + len(dynsym)] = dynsym
    data[0x1C00:0x1C00 + len(dynstr)] = dynstr
    data[0x1D00:0x1D00 + len(shstr)] = shstr
    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    data[:64] = struct.pack(
        "<16sHHIQQQIHHHHHH", ident, 2, machine, 1, 0, 0, 0x1E00, 0,
        64, 0, 0, 64, len(names), len(names) - 1)
    secs = [
        (0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
        (offsets[".text"], 1, 6, 0x2000, 0x1000, 0x100, 0, 0, 16, 0),
        (offsets[".eh_frame"], 1, 2, 0x401800, 0x1800, len(eh),
         0, 0, 8, 0),
        (offsets[".rela.dyn"], 4, 2, 0x401900, 0x1900, len(rela),
         0, 0, 8, 24),
        (offsets[".rodata"], 1, 2, 0x1A00, 0x1A00, 0x100, 0, 0, 8, 0),
        (offsets[".dynsym"], 11, 2, 0x401B00, 0x1B00, len(dynsym),
         0, 0, 8, 24),
        (offsets[".dynstr"], 3, 2, 0x401C00, 0x1C00, len(dynstr),
         0, 0, 1, 0),
        (offsets[".shstrtab"], 3, 0, 0, 0x1D00, len(shstr),
         0, 0, 1, 0),
    ]
    for i, sec in enumerate(secs):
        data[0x1E00 + i * 64:0x1E00 + (i + 1) * 64] = struct.pack(
            "<IIQQQQIIQQ", *sec)
    return bytes(data)


def synthetic_eh_frame():
    cie_body = bytes([1]) + b"zR\x00" + bytes([4, 0x78, 16, 1, 0x1B])
    cie_len = 4 + len(cie_body)
    cie_len += -cie_len % 4
    cie = struct.pack("<II", cie_len, 0) + cie_body
    cie += b"\x00" * (4 + cie_len - len(cie))
    out = cie
    for row in (FLAG, COMP):
        field = len(out) + 8
        loc = row[3] - (0x401800 + field)
        out += struct.pack("<IIiI", 12, len(out) + 4, loc,
                           row[4] - row[3])
    return out + b"\x00" * 4


class IdentityTests(unittest.TestCase):

    def test_packet_records_manifest_controls(self):
        raw = (PACKET / "records.json").read_bytes()
        rec = ins._validate_records(ins._read_records(raw))
        self.assertEqual(rec["task"], "RE-001-node115-lu-flag-completion")
        for row in ins.HELPERS:
            entry = rec[row[1]]
            self.assertEqual(entry["start"], hex(row[3]), row[0])
            self.assertEqual(entry["end"], hex(row[4]), row[0])
            self.assertEqual(entry["bytes"], row[6], row[0])
            self.assertEqual(entry["total_instructions"], row[8], row[0])
            self.assertEqual(entry["direct_e8_callers"], list(row[13]),
                             row[0])
        man = (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8")
        entries = ins._manifest_entries(man)
        self.assertEqual([n for _d, n in entries], ins.MANIFEST_NAMES)
        self.assertEqual(len(entries), 10)
        for digest, name in entries:
            path = Path(os.path.normpath(PACKET / name))
            self.assertEqual(
                hashlib.sha256(path.read_bytes()).hexdigest(), digest,
                name)
        self.assertEqual(ins.check_manifest(), 10)

    def test_packet_exhibits_recompute(self):
        total_b = total_lines = 0
        for row in ins.HELPERS:
            name, _key, stem, start, end, ret = row[:6]
            lines = ins.objdump_lines(start, end)
            self.assertIs(type(lines), list, name)
            self.assertEqual(
                ins.strict_count(PACKET / (stem + ".objdump.txt")),
                row[8], name)
            self.assertEqual(
                lines, (PACKET / (stem + ".objdump.txt"))
                .read_text(encoding="utf-8").splitlines(), name)
            claimed = ins._hex_bytes(
                (PACKET / (stem + ".hex")).read_bytes(), stem)
            self.assertEqual(len(claimed), end - start, name)
            self.assertEqual(hashlib.sha256(claimed).hexdigest(),
                             row[11], name)
            self.assertEqual(
                hashlib.sha256(claimed[:ret - start]).hexdigest(),
                row[12], name)
            self.assertEqual(claimed[ret - start], 0xC3, name)
            addr_lines = ins._address_lines(lines)
            self.assertEqual(len(addr_lines), row[8], name)
            self.assertEqual(
                sum(1 for addr, _c in addr_lines if addr < ret),
                row[9], name)
            self.assertEqual(
                sum(1 for addr, _c in addr_lines if addr >= ret),
                row[10], name)
            rows = ins._exhibit_tuples(lines, start, end, claimed)
            self.assertEqual(
                len(rows),
                sum(1 for _a, cont in addr_lines if not cont), name)
            for addr_text, byte_text, _mn, _op in rows:
                addr = int(addr_text, 16)
                shown = bytes.fromhex(byte_text.replace(" ", ""))
                self.assertEqual(
                    claimed[addr - start:addr - start + len(shown)],
                    shown, name)
            calls, jumps, rets = ins._parse_body(lines, claimed,
                                                 start, end)
            self.assertEqual(rets, [ret], name)
            self.assertEqual(
                calls,
                sorted([s for s, _t in ins.DIRECT_CALLS[name]]
                       + [s for s, _t in ins.GOT_CALLS[name]]), name)
            self.assertEqual(len(jumps), ins.JUMP_COUNTS[name], name)
            self.assertTrue(all(start <= t < end for _s, t in jumps),
                            name)
            total_b += end - start
            total_lines += row[8]
        self.assertEqual((total_b, total_lines), (1435, 364))
        # The two FDEs are disjoint, completion first.
        self.assertLess(COMP[4], FLAG[3])

    def test_spot_and_call_tables_recompute(self):
        claimed = {}
        for row in ins.HELPERS:
            claimed[row[0]] = ins._hex_bytes(
                (PACKET / (row[2] + ".hex")).read_bytes(), row[2])
        for va, hx in ins.SPOTS:
            row = FLAG if FLAG[3] <= va < FLAG[4] else COMP
            self.assertEqual(
                claimed[row[0]][va - row[3]:va - row[3] + len(hx) // 2]
                .hex(), hx, hex(va))
        for name, table in ins.DIRECT_CALLS.items():
            row = FLAG if name == "flag" else COMP
            for site, target in table:
                shown = claimed[name][site - row[3]:site - row[3] + 5]
                self.assertEqual(shown[0], 0xE8, hex(site))
                self.assertEqual(
                    site + 5 + struct.unpack("<i", shown[1:5])[0],
                    target, hex(site))
        for name, table in ins.GOT_CALLS.items():
            row = FLAG if name == "flag" else COMP
            for site, slot in table:
                shown = claimed[name][site - row[3]:site - row[3] + 6]
                self.assertEqual(shown[:2], b"\xff\x15", hex(site))
                self.assertEqual(
                    site + 6 + struct.unpack("<i", shown[2:6])[0],
                    slot, hex(site))

    def test_records_reader_tamper(self):
        for raw in (b'{"a":1,"a":2}', b'{"a":NaN}',
                    b'{"a":Infinity}', b'{"a":false}', b'{"a":3.0}',
                    b'{"a":null}', b'[1,2]', b'{"a":1} trailing'):
            with self.subTest(raw=raw):
                with self.assertRaises(ValueError):
                    ins._read_records(raw)
        self.assertEqual(ins._read_records(b'{"a":3}'), {"a": 3})
        rec = packet_records()
        for mutate in (
                lambda r: r["flag_helper"].__setitem__(
                    "start", "0x4dccf21"),
                lambda r: r["flag_helper"].__setitem__(
                    "end", "0X4DCD300"),
                lambda r: r["flag_helper"].__setitem__("bytes", 992.0),
                lambda r: r["completion_helper"].__setitem__(
                    "bytes", True),
                lambda r: r["completion_helper"].__setitem__(
                    "body_bytes", None),
                lambda r: r["flag_helper"]["direct_e8_callers"]
                .__setitem__(0, "0x4fb5300"),
                lambda r: r["binary"].__setitem__("size", True),
                lambda r: r.__setitem__("task", "RE-001-x"),
                lambda r: r.__setitem__("extra", 1),
                lambda r: r.__delitem__("flag_helper")):
            bad = copy.deepcopy(rec)
            mutate(bad)
            with self.assertRaises(ValueError):
                ins._validate_records(bad)

    def test_mixed_key_mappings(self):
        for bad in ({1: "a", "b": 2},
                    {"flag_helper": [{1: "x", "start": "0x4dccf20"}]},
                    {"outer": {"a": 1, 2: "b"}}):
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
        # Recorded spelling: one line of lowercase unspaced hex,
        # one trailing newline.
        self.assertEqual(ins._hex_bytes(b"5548\n"), b"\x55\x48")
        self.assertEqual(ins._hex_bytes(b"55\n"), b"\x55")
        for raw in (b"55 48\n", b"5548 \n", b" 5548\n",
                    b"5548\n\n", b"5548", b"5\n", b"554\n",
                    b"55\t48\n", b"", b"5548extra\n",
                    b"55\n48\n",      # wrapped spelling
                    b"5548\r\n", "5548\n", 123):
            with self.subTest(raw=raw):
                with self.assertRaises(ValueError):
                    ins._hex_bytes(raw)
        claimed = (PACKET / "fde86a0.hex").read_bytes()
        with self.assertRaises(ValueError):
            ins._hex_bytes(claimed.upper())
        with self.assertRaises(ValueError):
            ins._hex_bytes(claimed[:64] + b"\n" + claimed[64:])

    def test_insn_line_identity(self):
        self.assertEqual(ins.parse_line(GOOD),
                         ("4da86a0", "55", "push", "%rbp"))
        self.assertEqual(ins.addr_of(GOOD), COMP[3])
        self.assertEqual(ins.mnemonic_of(GOOD), "push")
        self.assertEqual(ins.mnemonic(GOOD), "push")
        self.assertIsNone(ins.mnemonic(""))
        self.assertIsNone(ins.jump_target(GOOD))
        for bad in ("04da86a0:\t55\tpush",
                    "4da86a0: 55 push",
                    GOOD + "\n",
                    "4DA86A0:\t55\tpush",
                    123, None):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    ins.parse_line(bad)
        lines = ins.objdump_lines(COMP[3], COMP[4])
        first = next(i for i, l in enumerate(lines)
                     if ins.parse_line(l) is not None)
        with self.assertRaises(ValueError):
            ins._strict_tuples(lines[:first]
                               + [lines[first + 1], lines[first]]
                               + lines[first + 2:])  # reorder
        with self.assertRaises(ValueError):
            ins._strict_tuples(lines[:first + 1]
                               + lines[first + 2:])  # gap
        with self.assertRaises(ValueError):
            ins._strict_tuples(lines + [lines[first]])  # duplicate

    def test_objdump_range_identity(self):
        for args in ((True, COMP[4]), (COMP[3], "x"),
                     (COMP[4], COMP[3]), (COMP[3], COMP[4] + 1),
                     (COMP[3], COMP[3] + 1), (FLAG[3], FLAG[4] - 1),
                     (0x4DA86A0, 0x4DCCF20)):
            with self.subTest(args=args):
                with self.assertRaises((TypeError, ValueError)):
                    ins.objdump_lines(*args)
        lines = ins.objdump_lines(FLAG[3], FLAG[4])
        self.assertIs(type(lines), list)
        self.assertEqual(len(ins._address_lines(lines)), 251)

    def test_scan_e8_identity(self):
        # Original bound range(TEXT_SIZE - 5), exercised on a
        # synthetic slice: a candidate at TEXT_SIZE-6 is
        # scanned, one at TEXT_SIZE-5 is not, exactly as the
        # original.
        saved = (ins.TEXT_OFF, ins.TEXT_SIZE)
        try:
            ins.TEXT_OFF, ins.TEXT_SIZE = 0, 0x100
            data = bytearray(0x100)
            for pos, want in ((0x40, True), (0xFA, True),
                              (0xFB, False)):
                data[:] = bytes(0x100)
                data[pos] = 0xE8
                rel = FLAG[3] - (ins.TEXT_VA + pos + 5)
                if pos + 5 <= len(data):
                    data[pos + 1:pos + 5] = struct.pack("<i", rel)
                self.assertEqual(
                    ins.scan_e8(bytes(data), FLAG[3]),
                    [ins.TEXT_VA + pos] if want else [], hex(pos))
            self.assertEqual(ins.scan_e8(bytearray(data), COMP[3]), [])
            for bad_data, bad_target in (("e8", FLAG[3]),
                                         (123, FLAG[3]),
                                         (bytes(data), True),
                                         (bytes(data), "0x4dccf20"),
                                         (bytes(0x80), FLAG[3])):
                with self.assertRaises(ValueError):
                    ins.scan_e8(bad_data, bad_target)
        finally:
            ins.TEXT_OFF, ins.TEXT_SIZE = saved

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
        rela = struct.pack("<QQq", 0x64DF4A0, 8, 0x635DE30)
        rela += struct.pack("<QQq", 0x64DF568, (1 << 32) | 6, 0)
        data = synthetic_elf(eh, rela)
        sections = ins._sections(data)
        self.assertEqual(sections[".text"][:3], (0x2000, 0x1000, 0x100))
        self.assertEqual(sections[".rodata"][:3],
                         (0x1A00, 0x1A00, 0x100))
        self.assertEqual(
            ins.parse_eh_frame(eh, 0x401800),
            [(FLAG[3], FLAG[4]), (COMP[3], COMP[4])])
        self.assertEqual(ins._rela_entries(data),
                         [(0x64DF4A0, 8, 0x635DE30),
                          (0x64DF568, (1 << 32) | 6, 0)])
        self.assertEqual(ins._read_va_from(data, 0x2000, 5),
                         b"\x55\x48\x89\xfd\xc3")
        for bad in (data[:40], b"\x7fELF" + data[4:40],
                    synthetic_elf(eh, rela, machine=0x28),
                    data[:0x1E00]):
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

    def test_parse_relocations_identity(self):
        rela = struct.pack("<QQq", 0x64DF4A0, 8, 0x635DE30)
        rela += struct.pack("<QQq", 0x64DF568, (1 << 32) | 6, 0)
        rela += struct.pack("<QQq", 0x649CC20, 8, 0x4402CD)
        image = synthetic_elf(b"", rela)
        relocs = ins.parse_relocations(image)
        self.assertEqual(relocs[0x64DF4A0],
                         ("R_X86_64_RELATIVE", "635de30", ""))
        self.assertEqual(relocs[0x64DF568],
                         ("R_X86_64_GLOB_DAT", "0", "memmove"))
        self.assertEqual(relocs[0x649CC20][1], "4402cd")
        self.assertEqual(ins.parse_rela_relative(image),
                         {0x64DF4A0: 0x635DE30, 0x649CC20: 0x4402CD})
        dup = synthetic_elf(b"", rela + struct.pack(
            "<QQq", 0x64DF4A0, 8, 0x635DE31))
        with self.assertRaises(ValueError):
            ins.parse_relocations(dup)
        bad_sym = synthetic_elf(b"", struct.pack(
            "<QQq", 0x1234, (9 << 32) | 6, 0))
        with self.assertRaises(ValueError):
            ins.parse_relocations(bad_sym)
        for bad in (123, None, image[:40]):
            with self.assertRaises(ValueError):
                ins.parse_relocations(bad)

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
        # expect(cond, msg, failures): merged exact shape.
        for cond, msg in ((1, "x"), ("false", "x"), ([1], "x"),
                          (True, 123), (False, None)):
            with self.assertRaisesRegex(
                    ValueError, "exact bool condition and str msg"):
                ins.expect(cond, msg, [])
        failures = []
        ins.expect(True, "checked fact", failures)
        self.assertEqual(failures, [])
        ins.expect(False, "checked fact", failures)
        self.assertEqual(failures, ["checked fact"])
        # text_bytes: merged exact-int range gate.
        data = bytes(range(256)) * 40
        self.assertEqual(
            ins.text_bytes(data, 0x1419300, 0x1419304),
            data[0x1418300:0x1418304])
        for bad in [(True, 0x1419304), (0x1419300, float(0x1419304)),
                    ("0x1419300", 0x1419304), (0x1419300, None)]:
            with self.assertRaisesRegex(TypeError, "exact int"):
                ins.text_bytes(data, *bad)
        for bad in [(0, 0x1419304), (0x14192FF, 0x1419304),
                    (0x1419304, 0x1419300)]:
            with self.assertRaisesRegex(
                    ValueError, "TEXT_VA <= va_start <= va_end"):
                ins.text_bytes(data, *bad)
        # off(va) exact gate.
        self.assertEqual(ins.off(0x1000), 0)
        self.assertEqual(ins.off(FLAG[3]), FLAG[3] - 0x1000)
        for bad_va in (True, 4096.0, "0x1000", None):
            with self.assertRaisesRegex(TypeError, "exact int va"):
                ins.off(bad_va)
        for bad_va in (0, 0xFFF, -1):
            with self.assertRaisesRegex(ValueError, "below 0x1000"):
                ins.off(bad_va)
        # rel32_call exact shapes over a synthetic image.
        raw = bytearray(ins.off(0x4FB530F) + 5)
        raw[ins.off(0x4FB530F)] = 0xE8
        struct.pack_into("<i", raw, ins.off(0x4FB530F) + 1,
                         FLAG[3] - (0x4FB530F + 5))
        self.assertEqual(ins.rel32_call(0x4FB530F, bytes(raw)), FLAG[3])
        self.assertIsNone(ins.rel32_call(0x4FB530F, bytes(len(raw))))
        for bad_site, bad_raw in ((True, bytes(raw)),
                                  (0x4FB530F, "raw"),
                                  (0x4FB530F, b"\xe8")):
            with self.assertRaises(ValueError):
                ins.rel32_call(bad_site, bad_raw)

    def test_tables_identity(self):
        ins._validate_tables()
        saved = ins.SPOTS
        try:
            ins.SPOTS = saved + (saved[0],)
            with self.assertRaises(ValueError):
                ins._validate_tables()
        finally:
            ins.SPOTS = saved
        saved = ins.JUMP_COUNTS
        try:
            ins.JUMP_COUNTS = {"flag": 25, "completion": 9}
            with self.assertRaises(ValueError):
                ins._validate_tables()
        finally:
            ins.JUMP_COUNTS = saved
        ins._validate_tables()

    def test_exhibit_tiling_identity(self):
        lines = ins.objdump_lines(COMP[3], COMP[4])
        claimed = ins._hex_bytes(
            (PACKET / "fde86a0.hex").read_bytes(), "fde86a0.hex")
        rows = ins._exhibit_tuples(lines, COMP[3], COMP[4], claimed)
        self.assertEqual(len(rows), 112)
        self.assertEqual(rows[0][1], "55")
        first = next(i for i, l in enumerate(lines)
                     if ins.parse_line(l) is not None)
        with self.assertRaises(ValueError):
            ins._exhibit_tuples(lines[:first + 1] + lines[first + 2:],
                                COMP[3], COMP[4], claimed)
        with self.assertRaises(ValueError):
            ins._exhibit_tuples(
                lines[:first] + [lines[first + 1], lines[first]]
                + lines[first + 2:], COMP[3], COMP[4], claimed)
        with self.assertRaises(ValueError):
            ins._exhibit_tuples(lines, COMP[3], COMP[4] + 1,
                                claimed + b"\x00")
        with self.assertRaises(ValueError):
            ins._exhibit_tuples(
                [l.replace("\t55", "\t56", 1) for l in lines],
                COMP[3], COMP[4], claimed)
        flipped = bytearray(claimed)
        flipped[0] ^= 0xFF
        with self.assertRaises(ValueError):
            ins._exhibit_tuples(lines, COMP[3], COMP[4], bytes(flipped))

    def test_body_identity(self):
        lines = ins.objdump_lines(COMP[3], COMP[4])
        calls, jumps, rets = ins._parse_body(lines, None,
                                             COMP[3], COMP[4])
        self.assertEqual(rets, [COMP[5]])
        self.assertEqual(len(calls), 6)
        self.assertEqual(len(jumps), 9)
        for bad in (
                ["04da86a0:\t55                   \tpush   %rbp"],
                [" 4da8749:\t0f 84 00 00 00 00    \tje     4da8749"],
                [" 4da86c9:\t90 00 00 00 00       \tcall   4d35b60"],
                [" 4da885b:\tcc                   \tint3"],
                [lines[-1], lines[-1]],
                [],
                "not lines",
                [123]):
            with self.assertRaises(ValueError):
                ins._parse_body(bad, None, COMP[3], COMP[4])

    def test_verify_and_main_fail_closed_without_binary(self):
        if (ROOT / "artifacts" / "node" / "115" / "hl-node").exists():
            self.skipTest("binary present")
        result = ins.verify()
        self.assertFalse(result["ok"])
        self.assertTrue(result["failures"])
        result = ins.verify(b"\x7fELF" + bytes(60), PACKET)
        self.assertFalse(result["ok"])
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(ins.main(), 1)
        summary = json.loads(out.getvalue())
        self.assertFalse(summary["ok"])

    def test_packet_copy_tamper_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            dst = Path(tmp) / "packet"
            shutil.copytree(PACKET, dst)
            hexpath = dst / "fde86a0.hex"
            hexpath.write_bytes(hexpath.read_bytes().upper())
            with self.assertRaises(ValueError):
                ins.objdump_lines(COMP[3], COMP[4], dst)
            with self.assertRaises(ValueError):
                ins.check_manifest(dst)

    def test_import_mutates_nothing(self):
        env_before = dict(os.environ)
        path_before = list(sys.path)
        load_tool()
        self.assertEqual(dict(os.environ), env_before)
        self.assertEqual(list(sys.path), path_before)

    def test_records_json_roundtrip_spelling(self):
        rec = packet_records()
        self.assertEqual(rec["flag_helper"]["start"], "0x4dccf20")
        self.assertEqual(rec["completion_helper"]["start"], "0x4da86a0")
        with self.assertRaises(ValueError):
            ins._parse_json(b'{"a":1,"a":1}', "records", exact=True)
        self.assertEqual(
            json.loads(json.dumps(rec))["flag_helper"]["bytes"], 992)


if __name__ == "__main__":
    unittest.main()
