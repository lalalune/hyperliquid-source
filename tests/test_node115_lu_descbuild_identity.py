#!/usr/bin/env python3
"""Identity tests for tools/node115_lu_descbuild.py.

Positive controls recompute the packet exhibits/records/MANIFEST
without the 105MB binary; tamper controls refuse the spellings the
old loose reader aliased (duplicate keys, NaN, float/bool counts,
mixed-key mappings, non-tiling objdump lines, symlinked paths,
truthy verdicts, re-spelled hex).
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
PACKET = ROOT / "research" / "work-items" / "RE-001-node115-lu-descbuild"


def load_tool():
    spec = importlib.util.spec_from_file_location(
        "node115_lu_descbuild",
        ROOT / "tools" / "node115_lu_descbuild.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ins = load_tool()
GOOD = " 63d9ba0:\tf3 0f 1e fa          \tendbr64"
SR = 0x63D9BA0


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
    fde = struct.pack("<IIiI", 12, len(cie) + 4, loc, 819)
    return cie + fde + b"\x00" * 4


class IdentityTests(unittest.TestCase):
    def test_packet_records_manifest_controls(self):
            raw = (PACKET / "records.json").read_bytes()
            rec = ins._validate_records(ins._read_records(raw))
            self.assertEqual(rec["census"]["thunk"]["E8"],
                             ["0x634ed44"])
            self.assertEqual(rec["census"]["body"]["E8"],
                             ["0x634c2a5"])
            self.assertEqual(rec["census"]["body"]["E9"],
                             ["0x63da084"])
            self.assertEqual(rec["descriptor"]["flagged_total"], 198)
            self.assertEqual(sorted(rec["exhibits"]),
                             ["db_entry", "db_final", "db_first",
                              "db_main", "db_thunk"])
            for name, start, stop, strict in ins.EXCERPTS:
                entry = rec["exhibits"][name]
                self.assertEqual(entry["bytes"], stop - start, name)
                self.assertEqual(entry["range"],
                                 [hex(start), hex(stop)], name)
                self.assertEqual(entry["strict"], strict, name)
            man = (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8")
            entries = ins._manifest_entries(man)
            self.assertEqual([n for _d, n in entries], ins.MANIFEST_NAMES)
            self.assertEqual(len(entries), 16)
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
        self.assertEqual((total_b, total_s), (429, 98))

    def test_packet_census_controls(self):
            rec = packet_records()
            self.assertEqual(ins.EXPECT_RELA, 60723)
            self.assertEqual(ins.THUNK_CALLERS, (0x634ED44,))
            self.assertEqual(ins.BODY_CALLERS, (0x634C2A5,))
            self.assertEqual(ins.BODY_JUMPERS, (0x63DA084,))
            self.assertEqual(rec["census"]["thunk"]["GOT"], [])
            self.assertEqual(rec["census"]["body"]["GOT"], [])
            self.assertEqual(rec["census"]["thunk"]["LEA"], [])
            self.assertEqual(rec["census"]["body"]["LEA"], [])
            self.assertEqual(rec["census"]["rela_dyn_entries"], 60723)
            self.assertEqual(len(ins.KEY_CALLS), 1)
            self.assertEqual(len(ins.RIP_LOADS), 4)
            self.assertEqual(len(ins.RODATA), 4)
            self.assertEqual(ins.RET_SITES, (0x63D9ED2,))
            self.assertEqual(ins.BODY_END - ins.BODY_START, 819)
            self.assertEqual(ins.THUNK_END - ins.THUNK_START, 9)
            for va, hx in ins.KEY_BYTES:
                for name, start, stop, _s in ins.EXCERPTS:
                    if start <= va and va + len(hx) // 2 <= stop:
                        claimed = ins._hex_bytes(
                            (PACKET / (name + ".hex")).read_bytes(), name)
                        self.assertEqual(
                            claimed[va - start:va - start + len(hx) // 2]
                            .hex(), hx, hex(va))
            spans = sorted((s, e) for _n, s, e, _x in ins.EXCERPTS)
            for (_s1, e1), (s2, _e2) in zip(spans, spans[1:]):
                self.assertLessEqual(e1, s2)
            for name, start, stop, _x in ins.EXCERPTS:
                self.assertTrue(
                    (ins.THUNK_START <= start and stop <= ins.THUNK_END)
                    or (ins.BODY_START <= start and stop <= ins.BODY_END),
                    name)
            by_name = {n: (s, e) for n, s, e, _x in ins.EXCERPTS}
            self.assertEqual(by_name["db_thunk"],
                             (0x63DA080, 0x63DA089))
            self.assertEqual(by_name["db_final"],
                             (0x63D9E3F, 0x63D9EC8))
            rets, calls, jumps = ins._exhibit_rows()
            self.assertEqual(rets, [])
            self.assertEqual(calls, [])
            self.assertEqual(dict(jumps), ins.EXHIBIT_JUMPS)
            self.assertEqual(len(jumps), 4)
            # Body parser positive controls: exhibited body lines
            # parse with no calls and the exhibited ja internal,
            # and a bare ret line is the single ret site.
            lines, _strict = ins.objdump_lines(0x63D9D10, 0x63D9D53)
            bcalls, bjumps, brets = ins._parse_body(lines)
            self.assertEqual(bcalls, [])
            self.assertEqual(bjumps, [(0x63D9D4D, 0x63D9E00)])
            self.assertEqual(brets, [])
            bcalls, bjumps, brets = ins._parse_body(
                [" 63d9ed2:\tc3                   \tret"])
            self.assertEqual((bcalls, bjumps, brets),
                             ([], [], [0x63D9ED2]))
            # Simulation + disjointness positive controls.
            sim = ins.check_simulation()
            self.assertEqual(sim["first_loop_pages"], [1, 3, 1])
            self.assertEqual((sim["cnt_30"], sim["cnt_2c"]), (34, 39))
            self.assertEqual(sim["eligible"], 172)
            self.assertEqual(sim["final_rsi"], 1 << 62)
            ins.check_disjoint()
            for bad in (True, 4096.0, "0x1000", None, 0, -16):
                with self.assertRaises(ValueError):
                    ins.pages_of(bad)
            self.assertEqual(ins.rip_target(0x63D9BA6, 7, -0x5F8060D),
                             0x4595A0)
            for args in ((True, 7, 0), (0x63D9BA6, True, 0),
                         (0x63D9BA6, 7, 1.5), (0x63D9BA6, 0, 0)):
                with self.assertRaises(ValueError):
                    ins.rip_target(*args)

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
                    lambda r: r["census"].__setitem__(
                        "rela_dyn_entries", 60724),
                    lambda r: r["census"].__setitem__(
                        "rela_dyn_entries", 60723.0),
                    lambda r: r["descriptor"].__setitem__(
                        "flagged_total", True),
                    lambda r: r["census"]["body"]
                    .__setitem__("E8", ["0x634c2a6"]),
                    lambda r: r["exhibits"]["db_entry"].__setitem__(
                        "bytes", 104.0),
                    lambda r: r["exhibits"]["db_main"].__setitem__(
                        "strict", True),
                    lambda r: r["target"].__setitem__("bytes", None),
                    lambda r: r["function"]["ret_sites"].__setitem__(
                        0, "0X63D9ED2"),
                    lambda r: r.__setitem__("extra", 1),
                    lambda r: r.__delitem__("census")):
                bad = copy.deepcopy(rec)
                mutate(bad)
                with self.assertRaises(ValueError):
                    ins._validate_records(bad)

    def test_mixed_key_mappings(self):
        for bad in ({1: "a", "b": 2},
                    {"exhibits": [{1: "x", "file": "db_entry.hex"}]},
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
        self.assertEqual(ins._hex_bytes(b"c3\n"), b"\xc3")
        for raw in (b"f3 0f\n", b"f3  0f\n", b"f30f \n",
                    b" f30f\n", b"f30f\n\n", b"f30f",
                    b"f\n", b"f30\n", b"f3\t0f\n", b"",
                    b"F30F\n", b"f30f extra\n", "f3\n", 123):
            with self.subTest(raw=raw):
                with self.assertRaises(ValueError):
                    ins._hex_bytes(raw)

    def test_insn_line_identity(self):
            self.assertEqual(ins.parse_line(GOOD),
                             ("63d9ba0", "f3 0f 1e fa", "endbr64", ""))
            self.assertEqual(ins.addr_of(GOOD), SR)
            self.assertEqual(ins.mnemonic_of(GOOD), "endbr64")
            self.assertEqual(ins.mnemonic(GOOD), "endbr64")
            self.assertIsNone(ins.jump_target(GOOD))
            for bad in ("063d9ba0:\tf3 0f 1e fa\tendbr64",
                        "63d9ba0: f3 0f 1e fa endbr64",
                        GOOD + "\n",
                        "63D9BA0:\tf3 0f 1e fa\tendbr64",
                        123, None):
                with self.subTest(bad=bad):
                    with self.assertRaises(ValueError):
                        ins.parse_line(bad)
            lines, _strict = ins.objdump_lines(SR, 0x63D9C08)
            first = next(i for i, l in enumerate(lines)
                         if ins.parse_line(l) is not None)
            with self.assertRaises(ValueError):
                ins._strict_tuples(lines[:first] + [lines[first + 1], lines[first]] + lines[first + 2:])  # reorder
            with self.assertRaises(ValueError):
                ins._strict_tuples(lines[:first + 1]
                                   + lines[first + 2:])  # gap
            with self.assertRaises(ValueError):
                ins._strict_tuples(lines + [lines[first]])  # duplicate
            with self.assertRaises(ValueError):
                ins._strict_tuples([GOOD, " 63d9ba2:\t00 00 "])

    def test_objdump_range_identity(self):
        for args in ((True, 0x63D9C08), (SR, "x"),
                     (0x63D9C08, SR), (SR, 0x63D9C09),
                     (SR, SR + 1), (ins.BODY_START, ins.BODY_END),
                     (ins.THUNK_START, ins.BODY_END)):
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
        # Original bound pos + 5 <= len(text): a candidate at
        # len-5 (ending exactly at the slice end) is scanned,
        # one at len-4 is not.
        tail = bytearray(0x100)
        tail[0xFB] = 0xE8
        tail[0xFC:0x100] = struct.pack(
            "<i", SR - (text_addr + 0xFB + 5))
        self.assertEqual(
            ins.scan_targets(bytes(tail), text_addr, 0xE8, SR),
            [text_addr + 0xFB])
        tail[:] = bytes(0x100)
        tail[0xFC] = 0xE8  # last four bytes: not scanned
        self.assertEqual(
            ins.scan_targets(bytes(tail), text_addr, 0xE8, SR), [])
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
            [(SR, SR + 819)])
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
            # check(name, ok, detail): merged exact shape.
            ins.check("positive control", True)
            ins.check("positive control", True, 123)
            before = list(ins.FAILURES)
            ins.check("recorded failure", False, "detail")
            self.assertEqual(ins.FAILURES,
                             before + ["recorded failure"])
            ins.FAILURES[:] = before
            for cond in (1, 0, "false", "", None, [1]):
                with self.assertRaisesRegex(TypeError, "exact bool"):
                    ins.check("fact", cond)
            for bad_name in (123, b"fact", None):
                with self.assertRaisesRegex(TypeError, "exact str"):
                    ins.check(bad_name, True)
            self.assertEqual(ins.FAILURES, before)
            for msg in (123, None, b"x", ["x"]):
                with self.assertRaises(ValueError):
                    ins.fail(msg)
            with self.assertRaises(SystemExit):
                ins.fail("checked fact")
            for args in ((True, 1), (SR, True), (SR, 0),
                         (SR, -1), ("0x63d9ba0", 1)):
                with self.assertRaises((TypeError, ValueError)):
                    ins.read_va(*args)
            # text_off(va) exact gate: exact int va (bool aliased 1),
            # va below 0x1000 refused instead of a negative
            # tail-slice offset.
            self.assertEqual(ins.text_off(0x1000), 0)
            self.assertEqual(ins.text_off(SR), SR - 0x1000)
            self.assertEqual(ins.va_to_off(SR), SR - 0x1000)
            for bad_va in (True, 4096.0, "0x1000", None):
                with self.assertRaisesRegex(TypeError, "exact int va"):
                    ins.text_off(bad_va)
            for bad_va in (0, 0x800, 0xFFF):
                with self.assertRaisesRegex(ValueError, "below 0x1000"):
                    ins.text_off(bad_va)
            # elf_sections identity: exact section table, 3-tuples.
            secs = ins.elf_sections(synthetic_elf())
            self.assertEqual(secs[".text"], (0x2000, 0x1000, 0x100))
            with self.assertRaises(ValueError):
                ins.elf_sections(b"\x7fELF" + b"\x00" * 40)
            for bad_image in (bytearray(synthetic_elf()),
                              memoryview(synthetic_elf())):
                with self.assertRaisesRegex(
                        ValueError, "exact bytes data"):
                    ins.elf_sections(bad_image)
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
            # main() takes no argv, exactly as the original, and fails
            # closed when the image cannot be read.
            saved = ins.BIN
            ins.BIN = PACKET / "missing-image"
            try:
                self.assertEqual(ins.main(), 1)
            finally:
                ins.BIN = saved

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
            lines, strict = ins.objdump_lines(0x63D9BA0, 0x63D9C08)
            self.assertEqual(strict, 23)
            claimed = ins._hex_bytes(
                (PACKET / "db_entry.hex").read_bytes(), "db_entry.hex")
            rows = ins._exhibit_tuples(lines, 0x63D9BA0, 0x63D9C08,
                                       claimed)
            self.assertEqual(len(rows), 23)
            self.assertEqual(rows[0][1], "f3 0f 1e fa")
            first = next(i for i, l in enumerate(lines)
                         if ins.parse_line(l) is not None)
            with self.assertRaises(ValueError):
                ins._exhibit_tuples(lines[:first + 1] + lines[first + 2:],
                                    0x63D9BA0, 0x63D9C08, claimed)
            with self.assertRaises(ValueError):
                ins._exhibit_tuples(
                    lines[:first] + [lines[first + 1], lines[first]]
                    + lines[first + 2:],
                    0x63D9BA0, 0x63D9C08, claimed)
            with self.assertRaises(ValueError):
                ins._exhibit_tuples(lines, 0x63D9BA0, 0x63D9C09,
                                    claimed[:-1])
            with self.assertRaises(ValueError):
                ins._exhibit_tuples(
                    [l.replace("\tf3", "\tf4", 1) for l in lines],
                    0x63D9BA0, 0x63D9C08, claimed)

    def test_key_tables_controls(self):
            self.assertEqual(len(ins.KEY_BYTES), 8)
            self.assertEqual(len(ins.KEY_CALLS), 1)
            self.assertEqual(len(ins.MANIFEST_NAMES), 16)
            self.assertIn((SR, "f30f1efa"), ins.KEY_BYTES)
            self.assertIn((ins.THUNK_START, "f30f1efa"), ins.KEY_BYTES)
            self.assertIn((0x63D9ED2, "c3"), ins.KEY_BYTES)
            self.assertIn((0x63DA084, 0xE9, ins.BODY_START,
                           "thunk jmp to body"), ins.KEY_CALLS)
            self.assertEqual(
                sum(stop - start for _n, start, stop, _s in ins.EXCERPTS),
                429)
            # text_off/sections keep their exact shapes.
            self.assertEqual(ins.text_off(0x1000), 0)
            self.assertEqual(ins.text_off(SR), SR - 0x1000)
            for bad_va in (True, 4096.0, "0x1000", None):
                with self.assertRaisesRegex(TypeError, "exact int va"):
                    ins.text_off(bad_va)
            for bad_va in (0, 0xFFF, -1):
                with self.assertRaisesRegex(ValueError, "below 0x1000"):
                    ins.text_off(bad_va)
            secs = ins.sections(synthetic_elf())
            self.assertEqual(secs[".text"][1:], (1, 0x2000, 0x1000, 0x100))
            self.assertEqual(secs[".rela.dyn"][1], 4)
            with self.assertRaises(ValueError):
                ins.sections(b"\x7fELF" + b"\x00" * 40)
            for bad_image in (bytearray(synthetic_elf()),
                              memoryview(synthetic_elf())):
                with self.assertRaisesRegex(
                        ValueError, "exact bytes data"):
                    ins.sections(bad_image)

    def test_body_and_fde_identity(self):
            # Body parser: exact lines only; a re-spelled
            # address, a rel8/rel32 disagreeing with its operand,
            # a non-E8 byte column, an out-of-body address, a
            # repeated address and bytes disagreeing with the
            # claimed body bytes are all refused instead of
            # regex-counted.
            lines, _strict = ins.objdump_lines(0x63D9D10, 0x63D9D53)
            bcalls, bjumps, brets = ins._parse_body(lines)
            self.assertEqual(bcalls, [])
            self.assertEqual(bjumps, [(0x63D9D4D, 0x63D9E00)])
            claimed = bytearray(ins.BODY_END - ins.BODY_START)
            hex_claimed = ins._hex_bytes(
                (PACKET / "db_main.hex").read_bytes(), "db_main.hex")
            claimed[0x63D9D10 - SR:0x63D9D53 - SR] = hex_claimed
            self.assertEqual(
                ins._parse_body(lines, bytes(claimed))[1],
                [(0x63D9D4D, 0x63D9E00)])
            claimed[0x63D9D4D - SR] ^= 0xFF
            with self.assertRaises(ValueError):
                ins._parse_body(lines, bytes(claimed))
            for bad in (
                    ["063d9d4d:\t0f 87 ad 00 00 00 \tja     63d9e00"],
                    [" 63d9d4d:\t0f 87 ad 00 00 00 \tja     63d9e01"],
                    [" 63d9c58:\t75 e2                \tjne    63d9c3d"],
                    [" 63d9ba0:\t90 26 95 f7 ff       \tcall   6363660"],
                    [" 63d9ed3:\tf3 0f 1e fa          \tendbr64"],
                    [lines[-1], lines[-1]],
                    [" 63d9d4d:\t0f 87 ad 00 00 00 \tja     63d9e00",
                     " 63d9d54:\t00 00 "],
                    [],
                    "not lines",
                    [123]):
                with self.assertRaises(ValueError):
                    ins._parse_body(bad)
            # Indirect calls are call sites (the old INSN_RE
            # counted every call mnemonic); ret-with-immediate
            # is not a bare ret.
            bcalls, bjumps, brets = ins._parse_body([
                " 63d9d59:\tff d0                \tcall   *%rax",
                " 63d9ed0:\tc2 08 00             \tret    $0x8"])
            self.assertEqual((bcalls, bjumps, brets),
                             ([0x63D9D59], [], []))
            # objdump elision / (bad) lines carry no call/jump
            # and are skipped exactly as the old regexes did.
            bcalls, bjumps, brets = ins._parse_body([
                "...",
                " 63d9ed1:\tff                   \t(bad)",
                " 63d9ed2:\tc3                   \tret"])
            self.assertEqual((bcalls, bjumps, brets),
                             ([], [], [0x63D9ED2]))
            # Exhibit row extraction over tiled exhibit lines.
            rets, calls, jumps = ins._exhibit_rows()
            self.assertEqual(rets, [])
            self.assertEqual(calls, [])
            self.assertEqual(dict(jumps), ins.EXHIBIT_JUMPS)

    def test_main_without_binary_fails_closed(self):
        if (ROOT / "artifacts" / "node" / "115" / "hl-node").exists():
            self.skipTest("binary present")
        self.assertEqual(ins.main(), 1)

    def test_import_mutates_nothing(self):
        env_before = dict(os.environ)
        path_before = list(sys.path)
        load_tool()
        self.assertEqual(dict(os.environ), env_before)
        self.assertEqual(list(sys.path), path_before)

    def test_records_json_roundtrip_spelling(self):
            rec = packet_records()
            self.assertEqual(rec["census"]["body"]["E8"],
                             ["0x634c2a5"])
            self.assertEqual(rec["descriptor"]["total_subblocks"], 232)
            self.assertEqual(sorted(rec["exhibits"]),
                             ["db_entry", "db_final", "db_first",
                              "db_main", "db_thunk"])
            with self.assertRaises(ValueError):
                ins._parse_json(b'{"a":1,"a":1}', "records", exact=True)
            self.assertEqual(
                json.loads(json.dumps(rec))["exhibits"]["db_entry"]
                ["bytes"], 104)


if __name__ == "__main__":
    unittest.main()
