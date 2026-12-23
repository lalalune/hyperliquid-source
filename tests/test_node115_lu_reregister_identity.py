#!/usr/bin/env python3
"""Identity tests for tools/node115_lu_reregister.py.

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
PACKET = ROOT / "research" / "work-items" / "RE-001-node115-lu-reregister"


def load_tool():
    spec = importlib.util.spec_from_file_location(
        "node115_lu_reregister",
        ROOT / "tools" / "node115_lu_reregister.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ins = load_tool()
GOOD = " 63d9070:\tf3 0f 1e fa          \tendbr64"
SR = 0x63D9070


def packet_records():
    return ins._read_records((PACKET / "records.json").read_bytes())


def synthetic_elf(eh=b"", rela=b"", machine=62):
    shstr = b"\x00.text\x00.eh_frame\x00.rela.dyn\x00.shstrtab\x00"
    data = bytearray(0x2000)
    data[0x1000:0x1005] = b"\x55\x48\x89\xfd\xc3"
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
    fde = struct.pack("<IIiI", 12, len(cie) + 4, loc, 711)
    return cie + fde + b"\x00" * 4


class IdentityTests(unittest.TestCase):


    def test_packet_records_manifest_controls(self):
            raw = (PACKET / "records.json").read_bytes()
            rec = ins._validate_records(ins._read_records(raw))
            self.assertEqual(rec["fde"], ["0x63d9070", "0x63d9337"])
            self.assertEqual(sorted(rec["exhibits"]),
                             ["rg_200", "rg_entry", "rg_insert",
                              "rg_remove", "rg_slot", "rg_tail"])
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
            lines = ins.objdump_lines(start, stop)
            self.assertIs(type(lines), list, name)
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
        self.assertEqual((total_b, total_s), (433, 102))



    def test_packet_census_controls(self):
            self.assertEqual(ins.EXPECT_RELA, 60723)
            self.assertEqual(ins.CALLERS, (0x63B7B0E, 0x63B7CB7, 0x63B7DA9, 0x63B7E6C,
                              0x63B8014, 0x63B83AC, 0x63B8455,
                              0x63B8A43, 0x63B8C95))
            self.assertEqual(ins.RET_SITES, [0x63D91C1, 0x63D92B6])
            self.assertEqual(ins.FDE_END - ins.FDE_START, 711)
            self.assertEqual(ins.CALLS, [(0x63D90A5, 0x63E8BF0), (0x63D9232, 0x63D8790),
                            (0x63D9247, 0x63D88D0)])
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
            for (_s1, e1), (s2, _e2) in zip(spans, spans[1:]):
                self.assertLessEqual(e1, s2)
            by_name = {n: (s, e) for n, s, e, _x in ins.EXCERPTS}
            self.assertEqual(by_name["rg_entry"],
                             (0x63D9070, 0x63D909D))
            self.assertEqual(by_name["rg_insert"],
                             (0x63D9264, 0x63D92B7))
            rets, calls, jumps = ins._exhibit_rows()
            self.assertEqual(rets, list(ins.RET_SITES))
            self.assertEqual(calls, sorted(ins.EXHIBIT_CALLS))
            self.assertEqual(dict(jumps), ins.EXHIBIT_JUMPS)
            self.assertEqual(len(jumps), 8)
            # No +0x12 mov stores in any exhibit.
            for name, start, stop, _s in ins.EXCERPTS:
                self.assertEqual(
                    ins._flag_lines(ins.objdump_lines(start, stop)),
                    [], name)
            self.assertEqual(
                len(ins._flag_lines(
                    [" 63d9070:\t48 89 46 12          \tmov    "
                     "%rax,0x12(%rsi)"])), 1)
            self.assertEqual(
                ins._flag_lines(
                    [" 63d9070:\t48 89 86 20 01 00 00 \tmov    "
                     "%rax,0x120(%rsi)"]),
                [])
            # Neighbour range collection keeps the original
            # semantics over exact types.
            self.assertEqual(
                ins._collect_ranges(
                    {"fde": ["0x1000", "0x1100"],
                     "insert_fde": {"start": "0x2000",
                                    "end": "0x2100"},
                     "exhibits": {"a": {"range": ["0x3000",
                                                  "0x3010"]},
                                  "b": {"range": [1, 2]},
                                  "c": {"range": ["0X4000",
                                                  "0x4010"]}}}),
                [(0x1000, 0x1100), (0x3000, 0x3010)])
            self.assertEqual(ins._collect_ranges({"fde": "x"}), [])
            self.assertEqual(ins._collect_ranges([1, 2]), [])
            # Body parser positive controls: the tail exhibit
            # parses with its two calls and three jumps, no
            # ret; a bare ret line alone is that ret.
            lines = ins.objdump_lines(0x63D922C, 0x63D9264)
            bcalls, bjumps, brets = ins._parse_body(lines)
            self.assertEqual(bcalls, [0x63D9232, 0x63D9247])
            self.assertEqual(bjumps, [(0x63D923B, 0x63D9166),
                                      (0x63D9255, 0x63D9175),
                                      (0x63D925E, 0x63D91BB)])
            self.assertEqual(brets, [])
            bcalls, bjumps, brets = ins._parse_body(
                [" 63d91c1:\tc3                   \tret"])
            self.assertEqual((bcalls, bjumps, brets),
                             ([], [], [0x63D91C1]))
            # mnemonic / jump_target exact shapes.
            self.assertEqual(ins.mnemonic(GOOD), "endbr64")
            self.assertIsNone(ins.mnemonic(""))
            self.assertIsNone(ins.mnemonic(
                " 63d907e:\t00 "))
            self.assertEqual(
                ins.jump_target(
                    " 63d908b:\t0f 84 2f 02 00 00    \tje     "
                    "63d92c0 <sym+0x1>"), 0x63D92C0)
            self.assertIsNone(ins.jump_target(GOOD))
            self.assertIsNone(ins.jump_target(""))
            with self.assertRaises(ValueError):
                ins.mnemonic("63D9070:\tf3\tendbr64")
            with self.assertRaises(ValueError):
                ins.jump_target(123)
            # rel32_call / rel32_jump exact shapes.
            raw = bytearray(ins.off(0x63B7B0E) + 5)
            raw[ins.off(0x63B7B0E)] = 0xE8
            struct.pack_into("<i", raw, ins.off(0x63B7B0E) + 1,
                             SR - (0x63B7B0E + 5))
            self.assertEqual(ins.rel32_call(0x63B7B0E, bytes(raw)), SR)
            self.assertIsNone(ins.rel32_call(0x63B7B0E, bytes(len(raw))))
            for bad_site, bad_raw in ((True, bytes(raw)),
                                      (0x63B7B0E, "raw"),
                                      (0x63B7B0E, b"\xe8")):
                with self.assertRaises(ValueError):
                    ins.rel32_call(bad_site, bad_raw)
            # Width 6 checks the 0x0f 0x84 je lead, as the
            # original: the je at 0x63d908b resolves, a 0x0f
            # lead with another second byte does not, and
            # width 2 (no original shape) returns None.
            wraw = bytearray(ins.off(0x63D908B) + 6)
            wraw[ins.off(0x63D908B):] = b"\x0f\x84\x2f\x02\x00\x00"
            self.assertEqual(
                ins.rel32_jump(0x63D908B, 6, bytes(wraw)), 0x63D92C0)
            wraw[ins.off(0x63D908B) + 1] = 0x85
            self.assertIsNone(
                ins.rel32_jump(0x63D908B, 6, bytes(wraw)))
            self.assertIsNone(
                ins.rel32_jump(0x63D908B, 2, bytes(wraw)))
            self.assertIsNone(
                ins.rel32_jump(0x63D908B, 3, bytes(wraw)))
            jraw = bytearray(ins.off(0x63D9326) + 5)
            jraw[ins.off(0x63D9326):] = b"\xe9\xdd\xfd\xff\xff"
            self.assertEqual(
                ins.rel32_jump(0x63D9326, 5, bytes(jraw)), 0x63D9108)
            jraw[ins.off(0x63D9326)] = 0xE8
            self.assertIsNone(
                ins.rel32_jump(0x63D9326, 5, bytes(jraw)))
            with self.assertRaises(TypeError):
                ins.rel32_jump(0x63D908B, True, bytes(wraw))
            with self.assertRaises(ValueError):
                ins.rel32_jump(0x63D908B, 6, bytes(wraw)[:-1])
            # Tampered exhibit hex is refused at the reader.
            claimed = (PACKET / "rg_entry.hex").read_bytes()
            with self.assertRaises(ValueError):
                ins._hex_bytes(claimed.upper())
            flipped = bytearray(ins._hex_bytes(claimed, "rg_entry.hex"))
            flipped[0] ^= 0xFF
            lines = ins.objdump_lines(0x63D9070, 0x63D909D)
            with self.assertRaises(ValueError):
                ins._exhibit_tuples(lines, 0x63D9070, 0x63D909D,
                                    bytes(flipped))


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
                    lambda r: r["fde"].__setitem__(0, "0x63d9071"),
                    lambda r: r["fde"].__setitem__(1, "0X63D9337"),
                    lambda r: r["exhibits"]["rg_entry"].__setitem__(
                        "bytes", 45.0),
                    lambda r: r["exhibits"]["rg_slot"].__setitem__(
                        "strict", True),
                    lambda r: r["exhibits"]["rg_200"].__setitem__(
                        "bytes", None),
                    lambda r: r["exhibits"]["rg_tail"]["range"].__setitem__(
                        0, "0x63d922d"),
                    lambda r: r["census"]["e8_to_fde"].__setitem__(
                        0, "0x63b7b0f"),
                    lambda r: r.__setitem__("packet", True),
                    lambda r: r.__setitem__("slug", "lu-reregister-x"),
                    lambda r: r.__setitem__("extra", 1),
                    lambda r: r.__delitem__("fde")):
                bad = copy.deepcopy(rec)
                mutate(bad)
                with self.assertRaises(ValueError):
                    ins._validate_records(bad)

    def test_mixed_key_mappings(self):
        for bad in ({1: "a", "b": 2},
                    {"exhibits": [{1: "x", "file": "rg_entry.hex"}]},
                    {"outer": {"a": 1, 2: "b"}},
                    {"fde": [{1: 2, "a": 3}]}):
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
        # Recorded spelling: lowercase space-separated byte
        # pairs on one line, one trailing newline.
        self.assertEqual(ins._hex_bytes(b"55 48\n"), b"\x55\x48")
        self.assertEqual(ins._hex_bytes(b"55\n"), b"\x55")
        self.assertEqual(ins._hex_bytes(b"c3\n"), b"\xc3")
        for raw in (b"5548\n", b"55  48\n", b"55 48 \n",
                    b" 55 48\n", b"55 48\n\n", b"55 48",
                    b"5\n", b"554\n", b"55\t48\n", b"",
                    b"55 48 extra\n", "55\n", 123):
            with self.subTest(raw=raw):
                with self.assertRaises(ValueError):
                    ins._hex_bytes(raw)


    def test_insn_line_identity(self):
            self.assertEqual(ins.parse_line(GOOD),
                             ("63d9070", "f3 0f 1e fa",
                              "endbr64", ""))
            self.assertEqual(ins.addr_of(GOOD), SR)
            self.assertEqual(ins.mnemonic_of(GOOD), "endbr64")
            for bad in ("063d9070:\tf3\tendbr64",
                        "63d9070: f3 endbr64",
                        GOOD + "\n",
                        "63D9070:\tf3\tendbr64",
                        123, None):
                with self.subTest(bad=bad):
                    with self.assertRaises(ValueError):
                        ins.parse_line(bad)
            lines = ins.objdump_lines(SR, 0x63D909D)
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
                ins._strict_tuples([GOOD, " 63d907e:\t00 00 "])


    def test_objdump_range_identity(self):
        for args in ((True, 0x63D909D), (SR, "x"),
                     (0x63D909D, SR), (SR, 0x63D909E),
                     (SR, SR + 1), (ins.FDE_START, 0x63D9108),
                     (0x63D909D, ins.FDE_END),
                     (0x63B7B07, 0x63B7B13)):
            with self.subTest(args=args):
                with self.assertRaises((TypeError, ValueError)):
                    ins.objdump_lines(*args)
        lines = ins.objdump_lines(SR, 0x63D909D)
        self.assertIs(type(lines), list)
        self.assertEqual(len(lines), 12)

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
        lea[pos:pos + 3] = b"\x49\x8d\x05"  # original prefix
        self.assertEqual(ins.lea_targets(bytes(lea), SR),
                         [ins.TEXT_VA + pos])
        lea[pos:pos + 3] = b"\x4d\x8d\x05"  # original prefix
        self.assertEqual(ins.lea_targets(bytes(lea), SR),
                         [ins.TEXT_VA + pos])
        lea[pos:pos + 3] = b"\x4a\x8d\x05"  # not an original prefix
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
            [(SR, SR + 711)])
        self.assertEqual(ins._rela_entries(data),
                         [(0x1234, 7, 0x5678), (0x9ABC, 8, -4)])
        self.assertEqual(ins._read_va_from(data, 0x2000, 5),
                         b"\x55\x48\x89\xfd\xc3")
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
            # check(name, ok, detail): merged exact shape;
            # detail is heterogeneous, left unchecked.
            ins.check("positive control", True)
            ins.check("positive control", True, 123)
            before = list(ins.FAILURES)
            ins.check("recorded failure", False, "detail")
            self.assertEqual(ins.FAILURES,
                             before + ["recorded failure"])
            ins.FAILURES[:] = before
            for ok in (1, 0, "false", "", None, [1]):
                with self.assertRaisesRegex(TypeError, "exact str"):
                    ins.check("fact", ok)
            for name in (123, None, b"fact"):
                with self.assertRaisesRegex(TypeError, "exact str"):
                    ins.check(name, True)
            self.assertEqual(ins.FAILURES, before)
            for args in ((True, 1), (SR, True), (SR, 0),
                         (SR, -1), ("0x63d9070", 1)):
                with self.assertRaises((TypeError, ValueError)):
                    ins.read_va(*args)
            # off(va) exact gate: exact int va (bool aliased
            # 1), va below 0x1000 refused instead of a negative
            # tail-slice offset.
            self.assertEqual(ins.off(0x1000), 0)
            self.assertEqual(ins.off(SR), SR - 0x1000)
            self.assertEqual(ins.va_off(SR), SR - 0x1000)
            for bad_va in (True, 4096.0, "0x1000", None):
                with self.assertRaisesRegex(TypeError, "exact int va"):
                    ins.off(bad_va)
            for bad_va in (0, 0x800, 0xFFF):
                with self.assertRaisesRegex(ValueError, "below 0x1000"):
                    ins.off(bad_va)
            # parse_rela_relative identity: exact image,
            # RELATIVE rows only, duplicate r_offset refused.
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
            lines = ins.objdump_lines(0x63D9070, 0x63D909D)
            claimed = ins._hex_bytes(
                (PACKET / "rg_entry.hex").read_bytes(), "rg_entry.hex")
            rows = ins._exhibit_tuples(lines, 0x63D9070, 0x63D909D,
                                       claimed)
            self.assertEqual(len(rows), 12)
            self.assertEqual(rows[0][1], "f3 0f 1e fa")
            first = next(i for i, l in enumerate(lines)
                         if ins.parse_line(l) is not None)
            with self.assertRaises(ValueError):
                ins._exhibit_tuples(lines[:first + 1] + lines[first + 2:],
                                    0x63D9070, 0x63D909D, claimed)
            with self.assertRaises(ValueError):
                ins._exhibit_tuples(
                    lines[:first] + [lines[first + 1], lines[first]]
                    + lines[first + 2:],
                    0x63D9070, 0x63D909D, claimed)
            with self.assertRaises(ValueError):
                ins._exhibit_tuples(lines, 0x63D9070, 0x63D909E,
                                    claimed[:-1])
            with self.assertRaises(ValueError):
                ins._exhibit_tuples(
                    [l.replace("\tf3", "\tf4", 1) for l in lines],
                    0x63D9070, 0x63D909D, claimed)

    def test_key_tables_controls(self):
            self.assertEqual(len(ins.KEY_BYTES), 12)
            self.assertEqual(len(ins.PADDING), 2)
            self.assertEqual(len(ins.MANIFEST_NAMES), 18)
            self.assertIn((SR, "f30f1efa"), ins.KEY_BYTES)
            self.assertIn((0x63D9320, "41bb70290000"),
                          ins.KEY_BYTES)
            self.assertEqual(
                sum(stop - start for _n, start, stop, _s in ins.EXCERPTS),
                433)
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
            lines = ins.objdump_lines(0x63D922C, 0x63D9264)
            bcalls, bjumps, brets = ins._parse_body(lines)
            self.assertEqual(bcalls, [0x63D9232, 0x63D9247])
            self.assertEqual(bjumps, [(0x63D923B, 0x63D9166),
                                      (0x63D9255, 0x63D9175),
                                      (0x63D925E, 0x63D91BB)])
            self.assertEqual(brets, [])
            claimed = bytearray(ins.FDE_END - ins.FDE_START)
            hex_claimed = ins._hex_bytes(
                (PACKET / "rg_tail.hex").read_bytes(), "rg_tail.hex")
            claimed[0x63D922C - SR:0x63D9264 - SR] = hex_claimed
            self.assertEqual(
                ins._parse_body(lines, bytes(claimed))[1],
                [(0x63D923B, 0x63D9166), (0x63D9255, 0x63D9175),
                 (0x63D925E, 0x63D91BB)])
            claimed[0x63D923B - SR] ^= 0xFF
            with self.assertRaises(ValueError):
                ins._parse_body(lines, bytes(claimed))
            for bad in (
                    ["063d908b:\t0f 84 2f 02 00 00    \tje     63d92c0"],
                    [" 63d908b:\t0f 84 2f 02 00 00    \tje     63d92c1"],
                    [" 63d9232:\t90 9d 02 01 00       \tcall   63d8790"],
                    [" 63d9337:\tcc                   \tint3"],
                    [lines[-1], lines[-1]],
                    [" 63d908b:\t0f 84 2f 02 00 00    \tje     63d92c0",
                     " 63d9337:\t00 00 "],
                    [],
                    "not lines",
                    [123]):
                with self.assertRaises(ValueError):
                    ins._parse_body(bad)
            bcalls, bjumps, brets = ins._parse_body([
                " 63d9070:\tff d0                \tcall   *%rax",
                " 63d91c1:\tc2 08 00             \tret    $0x8"])
            self.assertEqual((bcalls, bjumps, brets),
                             ([0x63D9070], [], []))
            bcalls, bjumps, brets = ins._parse_body([
                "...",
                " 63d91c0:\tff                   \t(bad)",
                " 63d91c1:\tc3                   \tret"])
            self.assertEqual((bcalls, bjumps, brets),
                             ([], [], [0x63D91C1]))
            rets, calls, jumps = ins._exhibit_rows()
            self.assertEqual(rets, list(ins.RET_SITES))
            self.assertEqual(calls, sorted(ins.EXHIBIT_CALLS))
            self.assertEqual(dict(jumps), ins.EXHIBIT_JUMPS)

    def test_neighbour_overlap_control(self):
        # Other packets record strings with control characters and
        # integers above u64: their ranges must still be checked.
        def neighbour(name, lo, hi):
            packet = ins.ROOT / "research" / "work-items" / name
            packet.mkdir(parents=True)
            (packet / "records.json").write_text(json.dumps({
                "symbol": "name\x00", "mask": (1 << 128) - 1,
                "exhibits": {"x": {"range": [hex(lo), hex(hi)]}}}))

        saved = ins.ROOT
        with tempfile.TemporaryDirectory() as tmp:
            ins.ROOT = Path(tmp).resolve()
            try:
                neighbour("RE-001-below", SR - 16, SR)
                neighbour("RE-001-above", ins.FDE_END, ins.FDE_END + 16)
                self.assertEqual(ins.check_disjoint(), 2)
                neighbour("RE-001-inside", SR + 1, SR + 2)
                with self.assertRaisesRegex(ValueError,
                                            "neighbour overlap"):
                    ins.check_disjoint()
            finally:
                ins.ROOT = saved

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
            self.assertEqual(rec["fde"], ["0x63d9070", "0x63d9337"])
            self.assertEqual(sorted(rec["exhibits"]),
                             ["rg_200", "rg_entry", "rg_insert",
                              "rg_remove", "rg_slot", "rg_tail"])
            with self.assertRaises(ValueError):
                ins._parse_json(b'{"a":1,"a":1}', "records", exact=True)
            self.assertEqual(
                json.loads(json.dumps(rec))["exhibits"]["rg_entry"]
                ["bytes"], 45)

if __name__ == "__main__":
    unittest.main()
