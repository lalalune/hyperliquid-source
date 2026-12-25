#!/usr/bin/env python3
"""Identity tests for tools/node115_lu_loopcaller.py.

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
PACKET = ROOT / "research" / "work-items" / "RE-001-node115-lu-loopcaller"


def load_tool():
    spec = importlib.util.spec_from_file_location(
        "node115_lu_loopcaller",
        ROOT / "tools" / "node115_lu_loopcaller.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ins = load_tool()
GOOD = " 63b81b0:\t41 57                \tpush   %r15"
SR = 0x63B81B0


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
    fde = struct.pack("<IIiI", 12, len(cie) + 4, loc, 871)
    return cie + fde + b"\x00" * 4


class IdentityTests(unittest.TestCase):


    def test_packet_records_manifest_controls(self):
            raw = (PACKET / "records.json").read_bytes()
            rec = ins._validate_records(ins._read_records(raw))
            self.assertEqual(rec["function"]["range"], ["0x63b81b0", "0x63b8517"])
            self.assertEqual(sorted(rec["exhibits"]),
                             ["lc_build", "lc_entry", "lc_loop",
                              "lc_ret", "lc_splice", "lc_take"])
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
        self.assertEqual((total_b, total_s), (475, 114))



    def test_packet_census_controls(self):
            self.assertEqual(ins.EXPECT_RELA, 60723)
            self.assertEqual(ins.CALLERS, (0x63B8BAF, 0x63B8C59,
                              0x63B8E1A, 0x63B8E95, 0x63B8F4D))
            self.assertEqual(ins.EXPECTED_E8,
                             ["0x63b8baf", "0x63b8c59", "0x63b8e1a",
                              "0x63b8e95", "0x63b8f4d"])
            self.assertEqual(ins.RET_SITES, [0x63B84D4])
            self.assertEqual(ins.FDE_END - ins.FDE_START, 871)
            self.assertEqual(len(ins.CALLS), 11)
            self.assertEqual(len(ins.BODY_CALLS), 18)
            self.assertIn((0x63B827F, 0x63D9340), ins.CALLS)
            self.assertIn((0x63B83AC, 0x63D9070), ins.CALLS)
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
            self.assertEqual(by_name["lc_entry"],
                             (0x63B81B0, 0x63B8212))
            self.assertEqual(by_name["lc_ret"],
                             (0x63B849A, 0x63B84D5))
            rets, calls, jumps = ins._exhibit_rows()
            self.assertEqual(rets, list(ins.RET_SITES))
            self.assertEqual(calls, sorted(ins.EXHIBIT_CALLS))
            self.assertEqual(len(calls), 7)
            self.assertEqual(dict(jumps), ins.EXHIBIT_JUMPS)
            self.assertEqual(len(jumps), 8)
            # Neighbour disjointness: thirteen recorded ranges,
            # none overlapping the FDE.
            self.assertEqual(len(ins.NEIGHBOURS), 13)
            self.assertEqual(ins.check_disjoint(), 13)
            for _label, (s, e) in ins.NEIGHBOURS.items():
                self.assertTrue(e <= ins.FDE_START
                                or s >= ins.FDE_END)
            # Body parser positive controls: the loop exhibit
            # parses with its two calls and two jumps, no ret;
            # a bare ret line alone is that ret.
            lines = ins.objdump_lines(0x63B8250, 0x63B8290)
            bcalls, bjumps, brets = ins._parse_body(lines)
            self.assertEqual(bcalls, [0x63B825A, 0x63B827F])
            self.assertEqual(bjumps, [(0x63B8273, 0x63B846C),
                                      (0x63B828A, 0x63B84D8)])
            self.assertEqual(brets, [])
            bcalls, bjumps, brets = ins._parse_body(
                [" 63b84d4:\tc3                   \tret"])
            self.assertEqual((bcalls, bjumps, brets),
                             ([], [], [0x63B84D4]))
            # mnemonic / jump_target exact shapes.
            self.assertEqual(ins.mnemonic(GOOD), "push")
            self.assertIsNone(ins.mnemonic(""))
            self.assertIsNone(ins.mnemonic(
                " 63b81b2:\t00 "))
            self.assertEqual(
                ins.jump_target(
                    " 63b820c:\t0f 85 de 02 00 00    \tjne    "
                    "63b84f0 <sym+0x1>"), 0x63B84F0)
            self.assertIsNone(ins.jump_target(GOOD))
            self.assertIsNone(ins.jump_target(""))
            with self.assertRaises(ValueError):
                ins.mnemonic("63B81B0:\t41\tpush")
            with self.assertRaises(ValueError):
                ins.jump_target(123)
            # rel32_call / rel32_jump exact shapes.
            raw = bytearray(ins.off(0x63B8BAF) + 5)
            raw[ins.off(0x63B8BAF)] = 0xE8
            struct.pack_into("<i", raw, ins.off(0x63B8BAF) + 1,
                             SR - (0x63B8BAF + 5))
            self.assertEqual(ins.rel32_call(0x63B8BAF, bytes(raw)), SR)
            self.assertIsNone(ins.rel32_call(0x63B8BAF, bytes(len(raw))))
            for bad_site, bad_raw in ((True, bytes(raw)),
                                      (0x63B8BAF, "raw"),
                                      (0x63B8BAF, b"\xe8")):
                with self.assertRaises(ValueError):
                    ins.rel32_call(bad_site, bad_raw)
            # Width 6 checks a 0f 8x lead (jne at 0x63b820c),
            # width 2 an eb/7x rel8 (jmp at 0x63b8408), width 5
            # the e9; other widths return None.
            wraw = bytearray(ins.off(0x63B820C) + 6)
            wraw[ins.off(0x63B820C):] = b"\x0f\x85\xde\x02\x00\x00"
            self.assertEqual(
                ins.rel32_jump(0x63B820C, 6, bytes(wraw)), 0x63B84F0)
            wraw[ins.off(0x63B820C) + 1] = 0x90
            self.assertIsNone(
                ins.rel32_jump(0x63B820C, 6, bytes(wraw)))
            self.assertIsNone(
                ins.rel32_jump(0x63B820C, 3, bytes(wraw)))
            sraw = bytearray(ins.off(0x63B8408) + 2)
            sraw[ins.off(0x63B8408):] = b"\xeb\x6c"
            self.assertEqual(
                ins.rel32_jump(0x63B8408, 2, bytes(sraw)), 0x63B8476)
            sraw[ins.off(0x63B8408)] = 0x90
            self.assertIsNone(
                ins.rel32_jump(0x63B8408, 2, bytes(sraw)))
            jraw = bytearray(ins.off(0x63B8408) + 5)
            jraw[ins.off(0x63B8408):] = b"\xe9\x6b\x00\x00\x00"
            self.assertEqual(
                ins.rel32_jump(0x63B8408, 5, bytes(jraw)), 0x63B8478)
            jraw[ins.off(0x63B8408)] = 0xE8
            self.assertIsNone(
                ins.rel32_jump(0x63B8408, 5, bytes(jraw)))
            with self.assertRaises(TypeError):
                ins.rel32_jump(0x63B820C, True, bytes(wraw))
            with self.assertRaises(ValueError):
                ins.rel32_jump(0x63B820C, 6, bytes(wraw)[:-1])
            # Tampered exhibit hex is refused at the reader.
            claimed = (PACKET / "lc_entry.hex").read_bytes()
            with self.assertRaises(ValueError):
                ins._hex_bytes(claimed.upper())
            flipped = bytearray(ins._hex_bytes(claimed, "lc_entry.hex"))
            flipped[0] ^= 0xFF
            lines = ins.objdump_lines(0x63B81B0, 0x63B8212)
            with self.assertRaises(ValueError):
                ins._exhibit_tuples(lines, 0x63B81B0, 0x63B8212,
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
                    lambda r: r["function"]["range"].__setitem__(
                        0, "0x63b81b1"),
                    lambda r: r["function"]["range"].__setitem__(
                        1, "0X63B8517"),
                    lambda r: r["exhibits"]["lc_entry"].__setitem__(
                        "bytes", 98.0),
                    lambda r: r["exhibits"]["lc_loop"].__setitem__(
                        "strict", True),
                    lambda r: r["exhibits"]["lc_take"].__setitem__(
                        "bytes", None),
                    lambda r: r["exhibits"]["lc_ret"]["range"].__setitem__(
                        0, "0x63b849b"),
                    lambda r: r["census"]["E8"].__setitem__(
                        0, "0x63b8bb0"),
                    lambda r: r["function"].__setitem__("bytes", True),
                    lambda r: r.__setitem__("packet", "RE-001-x"),
                    lambda r: r.__setitem__("extra", 1),
                    lambda r: r.__delitem__("function")):
                bad = copy.deepcopy(rec)
                mutate(bad)
                with self.assertRaises(ValueError):
                    ins._validate_records(bad)

    def test_mixed_key_mappings(self):
        for bad in ({1: "a", "b": 2},
                    {"exhibits": [{1: "x", "file": "lc_entry.hex"}]},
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
                    good.replace(lines[0][:64], lines[0][:64].upper(), 1),
                    good.replace("  README.md", " README.md", 1)):
            with self.subTest(bad=bad[:40]):
                with self.assertRaises(ValueError):
                    ins._manifest_entries(bad)


    def test_hex_exhibit_identity(self):
        # Recorded spelling: lowercase unspaced hex wrapped at
        # 32 characters (16 bytes) per line, one trailing
        # newline.
        self.assertEqual(ins._hex_bytes(b"5548\n"), b"\x55\x48")
        self.assertEqual(ins._hex_bytes(b"55\n"), b"\x55")
        self.assertEqual(
            ins._hex_bytes(b"55" * 16 + b"\n48\n"),
            b"\x55" * 16 + b"\x48")
        for raw in (b"55 48\n", b"5548 \n", b" 5548\n",
                    b"5548\n\n", b"5548", b"5\n", b"554\n",
                    b"55\t48\n", b"", b"5548extra\n",
                    b"55" * 15 + b"\n48\n",   # short non-final line
                    b"55" * 17 + b"\n",        # overlong line
                    "5548\n", 123):
            with self.subTest(raw=raw):
                with self.assertRaises(ValueError):
                    ins._hex_bytes(raw)


    def test_insn_line_identity(self):
            self.assertEqual(ins.parse_line(GOOD),
                             ("63b81b0", "41 57",
                              "push", "%r15"))
            self.assertEqual(ins.addr_of(GOOD), SR)
            self.assertEqual(ins.mnemonic_of(GOOD), "push")
            for bad in ("063b81b0:\t41\tpush",
                        "63b81b0: 41 push",
                        GOOD + "\n",
                        "63B81B0:\t41\tpush",
                        123, None):
                with self.subTest(bad=bad):
                    with self.assertRaises(ValueError):
                        ins.parse_line(bad)
            lines = ins.objdump_lines(SR, 0x63B8212)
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
                ins._strict_tuples([GOOD, " 63b81b3:\t00 00 "])


    def test_objdump_range_identity(self):
        for args in ((True, 0x63B8212), (SR, "x"),
                     (0x63B8212, SR), (SR, 0x63B8213),
                     (SR, SR + 1), (ins.FDE_START, 0x63B8250),
                     (0x63B8212, ins.FDE_END),
                     (0x63B8BA7, 0x63B8BB3)):
            with self.subTest(args=args):
                with self.assertRaises((TypeError, ValueError)):
                    ins.objdump_lines(*args)
        lines = ins.objdump_lines(SR, 0x63B8212)
        self.assertIs(type(lines), list)
        self.assertEqual(len(lines), 26)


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
        # Original bound range(len(text) - 7) for E8/E9 and
        # LEA alike: a candidate at len-8 is scanned, one at
        # len-7 is not, exactly as the original.
        tail = bytearray(0x100)
        tail[0xF8] = 0xE8
        tail[0xF9:0xFD] = struct.pack(
            "<i", SR - (text_addr + 0xF8 + 5))
        self.assertEqual(
            ins.scan_targets(bytes(tail), text_addr, 0xE8, SR),
            [text_addr + 0xF8])
        tail[:] = bytes(0x100)
        tail[0xF9] = 0xE8
        tail[0xFA:0xFE] = struct.pack(
            "<i", SR - (text_addr + 0xF9 + 5))
        self.assertEqual(
            ins.scan_targets(bytes(tail), text_addr, 0xE8, SR), [])
        # LEA census: original 0x48..0x4f prefixes/mask and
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
        for prefix in (0x49, 0x4A, 0x4D, 0x4F):
            lea[pos:pos + 3] = bytes([prefix, 0x8D, 0x05])
            self.assertEqual(ins.lea_targets(bytes(lea), SR),
                             [ins.TEXT_VA + pos], hex(prefix))
        for prefix in (0x47, 0x50):
            lea[pos:pos + 3] = bytes([prefix, 0x8D, 0x05])
            self.assertEqual(ins.lea_targets(bytes(lea), SR), [],
                             hex(prefix))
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
            [(SR, SR + 871)])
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
            # fail(msg): merged exact shape; exact str message,
            # prints FAIL and exits 1.
            for message in (123, None, b"x", ["x"]):
                with self.assertRaisesRegex(ValueError,
                                            "exact str message"):
                    ins.fail(message)
            with self.assertRaises(SystemExit) as ctx:
                ins.fail("checked fact")
            self.assertEqual(ctx.exception.code, 1)
            for args in ((True, 1), (SR, True), (SR, 0),
                         (SR, -1), ("0x63b81b0", 1)):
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
            lines = ins.objdump_lines(0x63B81B0, 0x63B8212)
            claimed = ins._hex_bytes(
                (PACKET / "lc_entry.hex").read_bytes(), "lc_entry.hex")
            rows = ins._exhibit_tuples(lines, 0x63B81B0, 0x63B8212,
                                       claimed)
            self.assertEqual(len(rows), 24)
            self.assertEqual(rows[0][1], "41 57")
            first = next(i for i, l in enumerate(lines)
                         if ins.parse_line(l) is not None)
            with self.assertRaises(ValueError):
                ins._exhibit_tuples(lines[:first + 1] + lines[first + 2:],
                                    0x63B81B0, 0x63B8212, claimed)
            with self.assertRaises(ValueError):
                ins._exhibit_tuples(
                    lines[:first] + [lines[first + 1], lines[first]]
                    + lines[first + 2:],
                    0x63B81B0, 0x63B8212, claimed)
            with self.assertRaises(ValueError):
                ins._exhibit_tuples(lines, 0x63B81B0, 0x63B8213,
                                    claimed[:-1])
            with self.assertRaises(ValueError):
                ins._exhibit_tuples(
                    [l.replace("\t41", "\t42", 1) for l in lines],
                    0x63B81B0, 0x63B8212, claimed)


    def test_key_tables_controls(self):
            self.assertEqual(len(ins.KEY_BYTES), 9)
            self.assertEqual(len(ins.PADDING), 1)
            self.assertEqual(len(ins.MANIFEST_NAMES), 18)
            self.assertIn((SR, "41574156"), ins.KEY_BYTES)
            self.assertIn((0x63B84C7, "4889e8"),
                          ins.KEY_BYTES)
            self.assertEqual(
                sum(stop - start for _n, start, stop, _s in ins.EXCERPTS),
                475)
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
            lines = ins.objdump_lines(0x63B8250, 0x63B8290)
            bcalls, bjumps, brets = ins._parse_body(lines)
            self.assertEqual(bcalls, [0x63B825A, 0x63B827F])
            self.assertEqual(bjumps, [(0x63B8273, 0x63B846C),
                                      (0x63B828A, 0x63B84D8)])
            self.assertEqual(brets, [])
            claimed = bytearray(ins.FDE_END - ins.FDE_START)
            hex_claimed = ins._hex_bytes(
                (PACKET / "lc_loop.hex").read_bytes(), "lc_loop.hex")
            claimed[0x63B8250 - SR:0x63B8290 - SR] = hex_claimed
            self.assertEqual(
                ins._parse_body(lines, bytes(claimed))[1],
                [(0x63B8273, 0x63B846C), (0x63B828A, 0x63B84D8)])
            claimed[0x63B8273 - SR] ^= 0xFF
            with self.assertRaises(ValueError):
                ins._parse_body(lines, bytes(claimed))
            for bad in (
                    ["063b820c:\t0f 85 de 02 00 00    \tjne    63b84f0"],
                    [" 63b820c:\t0f 85 de 02 00 00    \tjne    63b84f1"],
                    [" 63b827f:\t90 10 02 00 00       \tcall   63d9340"],
                    [" 63b8517:\tcc                   \tint3"],
                    [lines[-1], lines[-1]],
                    [" 63b820c:\t0f 85 de 02 00 00    \tjne    63b84f0",
                     " 63b8517:\t00 00 "],
                    [],
                    "not lines",
                    [123]):
                with self.assertRaises(ValueError):
                    ins._parse_body(bad)
            bcalls, bjumps, brets = ins._parse_body([
                " 63b81b0:\tff d0                \tcall   *%rax",
                " 63b84d4:\tc2 08 00             \tret    $0x8"])
            self.assertEqual((bcalls, bjumps, brets),
                             ([0x63B81B0], [], []))
            bcalls, bjumps, brets = ins._parse_body([
                "...",
                " 63b84d3:\tff                   \t(bad)",
                " 63b84d4:\tc3                   \tret"])
            self.assertEqual((bcalls, bjumps, brets),
                             ([], [], [0x63B84D4]))
            rets, calls, jumps = ins._exhibit_rows()
            self.assertEqual(rets, list(ins.RET_SITES))
            self.assertEqual(calls, sorted(ins.EXHIBIT_CALLS))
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
            self.assertEqual(rec["function"]["range"], ["0x63b81b0", "0x63b8517"])
            self.assertEqual(sorted(rec["exhibits"]),
                             ["lc_build", "lc_entry", "lc_loop",
                              "lc_ret", "lc_splice", "lc_take"])
            with self.assertRaises(ValueError):
                ins._parse_json(b'{"a":1,"a":1}', "records", exact=True)
            self.assertEqual(
                json.loads(json.dumps(rec))["exhibits"]["lc_entry"]
                ["bytes"], 98)

if __name__ == "__main__":
    unittest.main()
