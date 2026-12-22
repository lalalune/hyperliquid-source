#!/usr/bin/env python3
"""Identity tests for tools/node115_lu_context_reset.py.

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
PACKET = ROOT / "research" / "work-items" / "RE-001-node115-lu-context-reset"


def load_tool():
    spec = importlib.util.spec_from_file_location(
        "node115_lu_context_reset",
        ROOT / "tools" / "node115_lu_context_reset.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ins = load_tool()
GOOD = " 63d8a00:\tf3 0f 1e fa          \tendbr64"
SR = 0x63D8A00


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
    fde = struct.pack("<IIiI", 12, len(cie) + 4, loc, 277)
    return cie + fde + b"\x00" * 4


class IdentityTests(unittest.TestCase):
    def test_packet_records_manifest_controls(self):
            raw = (PACKET / "records.json").read_bytes()
            rec = ins._validate_records(ins._read_records(raw))
            self.assertEqual(rec["census"]["e8_to_fde"],
                             ["0x63b9080"])
            self.assertEqual(rec["census"]["e9_to_fde"], [])
            self.assertEqual(rec["exhibits_total_bytes"], 277)
            self.assertEqual(sorted(rec["exhibits"]),
                             ["rs_entry", "rs_loop", "rs_zero1",
                              "rs_zero2"])
            for name, start, stop, strict in ins.EXCERPTS:
                entry = rec["exhibits"][name]
                self.assertEqual(entry["bytes"], stop - start, name)
                self.assertEqual(entry["range"],
                                 [hex(start), hex(stop)], name)
                self.assertEqual(entry["strict"], strict, name)
            man = (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8")
            entries = ins._manifest_entries(man)
            self.assertEqual([n for _d, n in entries], ins.MANIFEST_NAMES)
            self.assertEqual(len(entries), 14)
            for digest, name in entries:
                path = Path(os.path.normpath(PACKET / name))
                self.assertEqual(
                    hashlib.sha256(path.read_bytes()).hexdigest(), digest,
                    name)
            ins.check_manifest()

    def test_packet_exhibits_recompute(self):
        total_b = total_s = 0
        for name, start, stop, strict in ins.EXCERPTS:
            lines = ins.objdump_lines(start, stop)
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
        self.assertEqual((total_b, total_s), (277, 57))

    def test_packet_census_controls(self):
            rec = packet_records()
            self.assertEqual(ins.EXPECT_RELA, 60723)
            self.assertEqual(ins.CALLERS, (0x63B9080,))
            self.assertEqual(rec["census"]["e9_to_fde"], [])
            self.assertEqual(rec["census"]["lea_to_fde"], [])
            self.assertEqual(rec["census"]["rela_dyn_entries"], 60723)
            self.assertEqual(rec["census"]["rela_dyn_addend_hits"], 0)
            self.assertEqual(ins.RET_SITES, (0x63D8B14,))
            self.assertEqual(ins.FDE_END - ins.FDE_START, 277)
            for va, hx in ins.KEY_BYTES:
                for name, start, stop, _s in ins.EXCERPTS:
                    if start <= va and va + len(hx) // 2 <= stop:
                        claimed = ins._hex_bytes(
                            (PACKET / (name + ".hex")).read_bytes(), name)
                        self.assertEqual(
                            claimed[va - start:va - start + len(hx) // 2]
                            .hex(), hx, hex(va))
            spans = sorted((s, e) for _n, s, e, _x in ins.EXCERPTS)
            self.assertEqual(spans[0][0], ins.FDE_START)
            self.assertEqual(spans[-1][1], ins.FDE_END)
            for (_s1, e1), (s2, _e2) in zip(spans, spans[1:]):
                self.assertEqual(e1, s2)
            by_name = {n: (s, e) for n, s, e, _x in ins.EXCERPTS}
            self.assertEqual(by_name["rs_entry"],
                             (0x63D8A00, 0x63D8A18))
            self.assertEqual(by_name["rs_zero2"],
                             (0x63D8AC3, 0x63D8B15))
            rets, calls, jumps = ins._exhibit_rows()
            self.assertEqual(rets, [0x63D8B14])
            self.assertEqual(calls, list(ins.INTERNAL_CALLS))
            self.assertEqual(dict(jumps), ins.EXHIBIT_JUMPS)
            self.assertEqual(len(jumps), 1)
            # Body parser positive controls: the loop exhibit
            # parses with the eight helper calls and the
            # loop-back jne; a bare ret line alone is that ret.
            lines = ins.objdump_lines(0x63D8A18, 0x63D8A68)
            bcalls, bjumps, brets = ins._parse_body(lines)
            self.assertEqual(bcalls, list(ins.INTERNAL_CALLS))
            self.assertEqual(bjumps, [(0x63D8A66, 0x63D8A18)])
            self.assertEqual(brets, [])
            bcalls, bjumps, brets = ins._parse_body(
                [" 63d8b14:\tc3                   \tret"])
            self.assertEqual((bcalls, bjumps, brets),
                             ([], [], [0x63D8B14]))
            # Loop/zero coverage positive controls over the
            # tiled exhibits, with tamper refusals.
            calls2, leas = ins.check_loop_coverage()
            self.assertEqual(calls2, list(ins.INTERNAL_CALLS))
            self.assertEqual(leas, [0x10 * i for i in range(1, 8)])
            stos, movups, movq = ins.check_zero_coverage()
            self.assertEqual(stos, [0x63D8AC0, 0x63D8AFB])
            self.assertEqual(movups, [0x408, 0x1488])
            self.assertEqual(len(movq), 8)
            loop_rows = ins._coverage_rows(["rs_loop"])
            with self.assertRaises(ValueError):
                ins._loop_coverage(loop_rows[:-1])
            with self.assertRaises(ValueError):
                ins._loop_coverage("rows")
            zero_rows = ins._coverage_rows(["rs_zero1", "rs_zero2"])
            with self.assertRaises(ValueError):
                ins._zero_coverage(zero_rows[:-5])
            with self.assertRaises(ValueError):
                ins._zero_coverage("rows")
            # rel32_call / rel32_jump / normalized_disassembly /
            # record_intervals exact shapes.
            raw = bytearray(ins.off(0x63B9080) + 5)
            raw[ins.off(0x63B9080)] = 0xE8
            struct.pack_into("<i", raw, ins.off(0x63B9080) + 1,
                             SR - (0x63B9080 + 5))
            self.assertEqual(ins.rel32_call(0x63B9080, bytes(raw)), SR)
            self.assertIsNone(ins.rel32_call(0x63B9080, bytes(len(raw))))
            for bad_site, bad_raw in ((True, bytes(raw)),
                                      (0x63B9080, "raw"),
                                      (0x63B9080, b"\xe8")):
                with self.assertRaises(ValueError):
                    ins.rel32_call(bad_site, bad_raw)
            jraw = bytearray(ins.off(0x63D8A66) + 2)
            jraw[ins.off(0x63D8A66):] = b"\x75\xb0"
            self.assertEqual(
                ins.rel32_jump(0x63D8A66, 2, bytes(jraw)), 0x63D8A18)
            self.assertIsNone(
                ins.rel32_jump(0x63D8A66, 5, bytes(jraw) + b"\x00" * 3))
            self.assertIsNone(ins.rel32_jump(0x63D8A66, 3, bytes(jraw)))
            with self.assertRaises(TypeError):
                ins.rel32_jump(0x63D8A66, True, bytes(jraw))
            with self.assertRaises(ValueError):
                ins.rel32_jump(0x63D8A66, 6, bytes(jraw))
            saved = " 63d8ac0:\tf3 48 ab\trep stos %rax,%es:(%rdi)"
            current = " 63d8ac0:\tf3 48 ab\trep stos %rax,(%rdi)"
            normalize = ins.normalized_disassembly
            self.assertEqual(normalize(saved), normalize(current))
            self.assertNotEqual(
                normalize(saved), normalize(current.replace("48 ab", "48 aa")))
            with self.assertRaises(TypeError):
                normalize(b"rep stos")
            self.assertEqual(
                ins.record_intervals(
                    {"exhibits": {"rs_entry": {
                        "range": ["0x63d8a00", "0x63d8a18"]}},
                     "fde": ["0x63d8a00", "0x63d8b15"],
                     "helper": {"range": ["0x63b9660", "0x63b9674"]}}),
                {(0x63D8A00, 0x63D8A18), (0x63D8A00, 0x63D8B15),
                 (0x63B9660, 0x63B9674)})
            # A string range is not a claim in the original walk.
            self.assertEqual(
                ins.record_intervals({"fde": "0x63d8a00..0x63d8b15"}),
                set())
            for bad in ({"range": [True, "0x2"]},
                        {"range": ["0x2"]},
                        {"range": ["0x63d8b15", "0x63d8a00"]},
                        [1, 2], "record"):
                with self.assertRaises(ValueError):
                    ins.record_intervals(bad)
            ins.check_disjoint()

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
                    lambda r: r.__setitem__("fde_bytes", True),
                    lambda r: r["census"]["e8_to_fde"].__setitem__(
                        0, "0x63b9081"),
                    lambda r: r["exhibits"]["rs_entry"].__setitem__(
                        "bytes", 24.0),
                    lambda r: r["exhibits"]["rs_loop"].__setitem__(
                        "strict", True),
                    lambda r: r.__setitem__("binary_bytes", None),
                    lambda r: r["ret_sites"].__setitem__(
                        0, "0X63D8B14"),
                    lambda r: r.__setitem__("extra", 1),
                    lambda r: r.__delitem__("census")):
                bad = copy.deepcopy(rec)
                mutate(bad)
                with self.assertRaises(ValueError):
                    ins._validate_records(bad)

    def test_mixed_key_mappings(self):
        for bad in ({1: "a", "b": 2},
                    {"exhibits": [{1: "x", "file": "rs_entry.hex"}]},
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
                             ("63d8a00", "f3 0f 1e fa", "endbr64", ""))
            self.assertEqual(ins.addr_of(GOOD), SR)
            self.assertEqual(ins.mnemonic_of(GOOD), "endbr64")
            self.assertEqual(ins.mnemonic(GOOD), "endbr64")
            self.assertIsNone(ins.jump_target(GOOD))
            for bad in ("063d8a00:\tf3 0f 1e fa\tendbr64",
                        "63d8a00: f3 0f 1e fa endbr64",
                        GOOD + "\n",
                        "63D8A00:\tf3 0f 1e fa\tendbr64",
                        123, None):
                with self.subTest(bad=bad):
                    with self.assertRaises(ValueError):
                        ins.parse_line(bad)
            lines = ins.objdump_lines(SR, 0x63D8A18)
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
                ins._strict_tuples([GOOD, " 63d8a02:\t00 00 "])

    def test_objdump_range_identity(self):
        for args in ((True, 0x63D8A18), (SR, "x"),
                     (0x63D8A18, SR), (SR, 0x63D8A19),
                     (SR, SR + 1), (ins.FDE_START, 0x63D8A68),
                     (0x63D8A18, ins.FDE_END)):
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
        # Original bound range(len(text) - 5): a candidate at
        # len-6 is scanned, one at len-5 (ending exactly at
        # the slice end) is not, exactly as the original.
        tail = bytearray(0x100)
        tail[0xFA] = 0xE8
        tail[0xFB:0xFF] = struct.pack(
            "<i", SR - (text_addr + 0xFA + 5))
        self.assertEqual(
            ins.scan_targets(bytes(tail), text_addr, 0xE8, SR),
            [text_addr + 0xFA])
        tail[:] = bytes(0x100)
        tail[0xFB] = 0xE8
        tail[0xFC:0x100] = struct.pack(
            "<i", SR - (text_addr + 0xFB + 5))
        self.assertEqual(
            ins.scan_targets(bytes(tail), text_addr, 0xE8, SR), [])
        # LEA census: original prefixes/mask and
        # range(len(text) - 7) bound.
        lea = bytearray(0x100)
        pos = 0x40
        lea[pos:pos + 3] = b"\x48\x8d\x05"
        struct.pack_into("<i", lea, pos + 3,
                         SR - (ins.TEXT_VA + pos + 7))
        self.assertEqual(ins.lea_targets(bytes(lea), SR),
                         [ins.TEXT_VA + pos])
        lea[pos + 2] = 0x45  # modrm mask no longer rip-relative
        self.assertEqual(ins.lea_targets(bytes(lea), SR), [])
        tail_lea = bytearray(0x100)
        pos = 0xF8  # len-8: scanned
        tail_lea[pos:pos + 3] = b"\x4c\x8d\x3d"
        struct.pack_into("<i", tail_lea, pos + 3,
                         SR - (ins.TEXT_VA + pos + 7))
        self.assertEqual(ins.lea_targets(bytes(tail_lea), SR),
                         [ins.TEXT_VA + pos])
        tail_lea[:] = bytes(0x100)
        pos = 0xF9  # len-7: not scanned, exactly as the original
        tail_lea[pos:pos + 3] = b"\x4c\x8d\x3d"
        struct.pack_into("<i", tail_lea, pos + 3,
                         SR - (ins.TEXT_VA + pos + 7))
        self.assertEqual(ins.lea_targets(bytes(tail_lea), SR), [])
        with self.assertRaises(ValueError):
            ins.lea_targets("lea", SR)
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
            [(SR, SR + 277)])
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
            for args in ((True, 1), (SR, True), (SR, 0),
                         (SR, -1), ("0x63d8a00", 1)):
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
            # main() takes no argv, exits via SystemExit(1) on
            # failure and returns on success, exactly as the
            # original (fails closed without the binary).
            if not (ROOT / "artifacts" / "node" / "115"
                    / "hl-node").exists():
                with self.assertRaises(SystemExit) as ctx:
                    ins.main()
                self.assertEqual(ctx.exception.code, 1)

    def test_tables_identity(self):
        ins._validate_tables()
        saved = ins.KEY_BYTES
        try:
            ins.KEY_BYTES = saved + [saved[0]]
            with self.assertRaises(ValueError):
                ins._validate_tables()
        finally:
            ins.KEY_BYTES = saved
        saved = ins.CALLERS
        try:
            ins.CALLERS = saved[:-1] + (saved[-1] + 1,)
            with self.assertRaises(ValueError):
                ins._validate_tables()
        finally:
            ins.CALLERS = saved
        ins._validate_tables()

    def test_exhibit_tiling_identity(self):
            lines = ins.objdump_lines(0x63D8A00, 0x63D8A18)
            claimed = ins._hex_bytes(
                (PACKET / "rs_entry.hex").read_bytes(), "rs_entry.hex")
            rows = ins._exhibit_tuples(lines, 0x63D8A00, 0x63D8A18,
                                       claimed)
            self.assertEqual(len(rows), 8)
            self.assertEqual(rows[0][1], "f3 0f 1e fa")
            first = next(i for i, l in enumerate(lines)
                         if ins.parse_line(l) is not None)
            with self.assertRaises(ValueError):
                ins._exhibit_tuples(lines[:first + 1] + lines[first + 2:],
                                    0x63D8A00, 0x63D8A18, claimed)
            with self.assertRaises(ValueError):
                ins._exhibit_tuples(
                    lines[:first] + [lines[first + 1], lines[first]]
                    + lines[first + 2:],
                    0x63D8A00, 0x63D8A18, claimed)
            with self.assertRaises(ValueError):
                ins._exhibit_tuples(lines, 0x63D8A00, 0x63D8A19,
                                    claimed[:-1])
            with self.assertRaises(ValueError):
                ins._exhibit_tuples(
                    [l.replace("\tf3", "\tf4", 1) for l in lines],
                    0x63D8A00, 0x63D8A18, claimed)

    def test_key_tables_controls(self):
            self.assertEqual(len(ins.KEY_BYTES), 11)
            self.assertEqual(len(ins.PADDING), 1)
            self.assertEqual(len(ins.MANIFEST_NAMES), 14)
            self.assertIn((SR, "f30f1efa4154"), ins.KEY_BYTES)
            self.assertIn((0x63D8B14, "c3"), ins.KEY_BYTES)
            self.assertIn((0x63D8B20, "f30f1efa"), ins.KEY_BYTES)
            self.assertEqual(
                sum(stop - start for _n, start, stop, _s in ins.EXCERPTS),
                277)
            # off/text_off keep their exact shapes.
            self.assertEqual(ins.off(0x1000), 0)
            self.assertEqual(ins.text_off(SR), SR - 0x1000)
            self.assertEqual(ins.va_to_off(SR), SR - 0x1000)
            for bad_va in (True, 4096.0, "0x1000", None):
                with self.assertRaisesRegex(TypeError, "exact int va"):
                    ins.off(bad_va)
            for bad_va in (0, 0xFFF, -1):
                with self.assertRaisesRegex(ValueError, "below 0x1000"):
                    ins.off(bad_va)

    def test_body_and_fde_identity(self):
            # Body parser: exact lines only; a re-spelled
            # address, a rel8 disagreeing with its operand, a
            # non-E8 call byte column, an out-of-FDE address, a
            # repeated address and bytes disagreeing with the
            # claimed FDE bytes are all refused instead of
            # regex-counted.
            lines = ins.objdump_lines(0x63D8A18, 0x63D8A68)
            bcalls, bjumps, brets = ins._parse_body(lines)
            self.assertEqual(bcalls, list(ins.INTERNAL_CALLS))
            self.assertEqual(bjumps, [(0x63D8A66, 0x63D8A18)])
            self.assertEqual(brets, [])
            claimed = bytearray(ins.FDE_END - ins.FDE_START)
            hex_claimed = ins._hex_bytes(
                (PACKET / "rs_loop.hex").read_bytes(), "rs_loop.hex")
            claimed[0x63D8A18 - SR:0x63D8A68 - SR] = hex_claimed
            self.assertEqual(
                ins._parse_body(lines, bytes(claimed))[1],
                [(0x63D8A66, 0x63D8A18)])
            claimed[0x63D8A66 - SR] ^= 0xFF
            with self.assertRaises(ValueError):
                ins._parse_body(lines, bytes(claimed))
            for bad in (
                    ["063d8a66:\t75 b0                \tjne    63d8a18"],
                    [" 63d8a66:\t75 b0                \tjne    63d8a19"],
                    [" 63d8a1b:\t90 40 0c fe ff       \tcall   63b9660"],
                    [" 63d8b15:\tcc                   \tint3"],
                    [lines[-1], lines[-1]],
                    [" 63d8a66:\t75 b0                \tjne    63d8a18",
                     " 63d8b15:\t00 00 "],
                    [],
                    "not lines",
                    [123]):
                with self.assertRaises(ValueError):
                    ins._parse_body(bad)
            # Indirect calls are call sites (the old mnemonic
            # count counted every call mnemonic); ret-with-
            # immediate is not a bare ret.
            bcalls, bjumps, brets = ins._parse_body([
                " 63d8a80:\tff d0                \tcall   *%rax",
                " 63d8b10:\tc2 08 00             \tret    $0x8"])
            self.assertEqual((bcalls, bjumps, brets),
                             ([0x63D8A80], [], []))
            # objdump elision / (bad) lines carry no call/jump
            # and are skipped exactly as the old regexes did.
            bcalls, bjumps, brets = ins._parse_body([
                "...",
                " 63d8b13:\tff                   \t(bad)",
                " 63d8b14:\tc3                   \tret"])
            self.assertEqual((bcalls, bjumps, brets),
                             ([], [], [0x63D8B14]))
            # Exhibit row extraction over tiled exhibit lines.
            rets, calls, jumps = ins._exhibit_rows()
            self.assertEqual(rets, [0x63D8B14])
            self.assertEqual(calls, list(ins.INTERNAL_CALLS))
            self.assertEqual(dict(jumps), ins.EXHIBIT_JUMPS)

    def test_main_without_binary_fails_closed(self):
        if (ROOT / "artifacts" / "node" / "115" / "hl-node").exists():
            self.skipTest("binary present")
        with self.assertRaises(SystemExit) as ctx:
            ins.main()
        self.assertEqual(ctx.exception.code, 1)

    def test_import_mutates_nothing(self):
        env_before = dict(os.environ)
        path_before = list(sys.path)
        load_tool()
        self.assertEqual(dict(os.environ), env_before)
        self.assertEqual(list(sys.path), path_before)

    def test_records_json_roundtrip_spelling(self):
            rec = packet_records()
            self.assertEqual(rec["census"]["e8_to_fde"],
                             ["0x63b9080"])
            self.assertEqual(rec["exhibits_total_bytes"], 277)
            self.assertEqual(sorted(rec["exhibits"]),
                             ["rs_entry", "rs_loop", "rs_zero1",
                              "rs_zero2"])
            with self.assertRaises(ValueError):
                ins._parse_json(b'{"a":1,"a":1}', "records", exact=True)
            self.assertEqual(
                json.loads(json.dumps(rec))["exhibits"]["rs_entry"]
                ["bytes"], 24)


if __name__ == "__main__":
    unittest.main()
