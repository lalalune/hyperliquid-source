#!/usr/bin/env python3
"""Identity tests for tools/node115_lu_central_flush.py.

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
PACKET = ROOT / "research" / "work-items" / "RE-001-node115-lu-central-flush"


def load_tool():
    spec = importlib.util.spec_from_file_location(
        "node115_lu_central_flush",
        ROOT / "tools" / "node115_lu_central_flush.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ins = load_tool()
GOOD = " 63eaef0:\t4d 8b 2e             \tmov    (%r14),%r13"
SR = 0x63EAD50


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
    fde = struct.pack("<IIiI", 12, len(cie) + 4, loc, 308)
    return cie + fde + b"\x00" * 4


class IdentityTests(unittest.TestCase):
    def test_packet_records_manifest_controls(self):
            raw = (PACKET / "records.json").read_bytes()
            rec = ins._validate_records(ins._read_records(raw))
            self.assertEqual(
                rec["census"]["small_flush"]["direct_e8"],
                [hex(s) for s in ins.CENSUS[ins.SMALL][0]])
            self.assertEqual(
                [e["file"] for e in rec["excerpts"]],
                ["small_lock.hex", "large_gate.hex",
                 "push_large.hex", "large_tail.hex"])
            for (name, start, stop, strict), entry in zip(
                    ins.EXCERPTS, rec["excerpts"]):
                self.assertEqual(entry["file"], name + ".hex", name)
                self.assertEqual(entry["bytes"], stop - start, name)
                self.assertEqual(entry["start"], hex(start), name)
                self.assertEqual(entry["end"], hex(stop), name)
                self.assertEqual(entry["strict_mnemonic_lines"],
                                 strict, name)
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
        self.assertEqual((total_b, total_s), (412, 92))

    def test_packet_census_controls(self):
            rec = packet_records()
            self.assertEqual(sorted(ins.CENSUS),
                             sorted([ins.SMALL, ins.LARGE,
                                     ins.PUSH_SMALL,
                                     ins.PUSH_LARGE]))
            self.assertEqual(
                {t: len(v[0]) for t, v in ins.CENSUS.items()},
                {ins.SMALL: 12, ins.LARGE: 14,
                 ins.PUSH_SMALL: 14, ins.PUSH_LARGE: 14})
            for target, (e8, e9) in ins.CENSUS.items():
                self.assertEqual(e9, [])
                self.assertEqual(e8, sorted(set(e8)))
            self.assertEqual(
                rec["census"]["large_flush"]["direct_e8"],
                [hex(s) for s in ins.CENSUS[ins.LARGE][0]])
            self.assertEqual(ins.CENSUS_E9, [])
            self.assertEqual(ins.CENSUS_LEA, [])
            self.assertEqual(ins.INTERNAL_CALLS,
                             {0x63EAF51: 0x63F17B0,
                              0x63BD682: 0x63C0340,
                              0x63EC055: 0x63F0A70})
            self.assertEqual(len(ins.KEY_CALLS), 16)
            self.assertEqual(ins.RET_SITES,
                             (0x63EB586, 0x63EC0AE,
                              0x6361303, 0x63BD6A4))
            # Key bytes that fall inside an exhibit match its hex.
            for va, hx, _label in ins.KEY_BYTES:
                for name, start, stop, _s in ins.EXCERPTS:
                    if start <= va and va + len(hx) // 2 <= stop:
                        claimed = ins._hex_bytes(
                            (PACKET / (name + ".hex")).read_bytes(), name)
                        self.assertEqual(
                            claimed[va - start:va - start + len(hx) // 2]
                            .hex(), hx, hex(va))
            # Twelve prior claimed ranges, disjoint from exhibits.
            self.assertEqual(len(ins.NEIGHBOURS), 12)
            self.assertEqual(ins.check_neighbours(), 12)
            spans = sorted((s, e) for _n, s, e, _x in ins.EXCERPTS)
            for (_s1, e1), (s2, _e2) in zip(spans, spans[1:]):
                self.assertLessEqual(e1, s2)
            for name, start, stop, _x in ins.EXCERPTS:
                self.assertTrue(any(
                    lo <= start and stop <= hi
                    for lo, hi, _r in ins.FDES.values()), name)
            by_name = {n: (s, e) for n, s, e, _x in ins.EXCERPTS}
            self.assertEqual(by_name["small_lock"],
                             (0x63EAEF0, 0x63EAF7E))
            self.assertEqual(by_name["large_gate"],
                             (0x63EB9D0, 0x63EBA48))
            self.assertEqual(by_name["push_large"],
                             (ins.PUSH_LARGE, 0x63BD687))
            self.assertEqual(by_name["large_tail"],
                             (0x63EC019, 0x63EC068))
            # Exhibited shape: three calls, five jumps, no ret
            # inside the excerpts.
            rets, calls, jumps = ins._exhibit_rows()
            self.assertEqual(rets, [])
            self.assertEqual(sorted(calls), sorted(ins.INTERNAL_CALLS))
            self.assertEqual(dict(jumps), ins.EXHIBIT_JUMPS)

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
                    lambda r: r["census"]["small_flush"][
                        "direct_e8"].__setitem__(0, "0X6351525"),
                    lambda r: r["census"]["large_flush"][
                        "direct_e8"].__setitem__(1, "0x63521f9"),
                    lambda r: r["census"]["push_small"].__setitem__(
                        "got_slots", ["0x63612b0"]),
                    lambda r: r["binary"].__setitem__(
                        "size", 105896032.0),
                    lambda r: r["binary"].__setitem__("size", True),
                    lambda r: r["excerpts"][0].__setitem__(
                        "bytes", 142.0),
                    lambda r: r["excerpts"][1].__setitem__(
                        "strict_mnemonic_lines", True),
                    lambda r: r["excerpts"][2].__setitem__(
                        "file", None),
                    lambda r: r["fdes"]["small_flush"].__setitem__(
                        "main_ret", "0x63eb587"),
                    lambda r: r.__setitem__("extra", 1),
                    lambda r: r.__delitem__("census")):
                bad = copy.deepcopy(rec)
                mutate(bad)
                with self.assertRaises(ValueError):
                    ins._validate_records(bad)

    def test_mixed_key_mappings(self):
        for bad in ({1: "a", "b": 2},
                    {"exhibits": [{1: "x", "file": "small_lock.hex"}]},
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
                             ("63eaef0", "4d 8b 2e", "mov",
                              "(%r14),%r13"))
            self.assertEqual(ins.addr_of(GOOD), 0x63EAEF0)
            self.assertEqual(ins.mnemonic_of(GOOD), "mov")
            for bad in ("063eaef0:\t4d 8b 2e\tmov    (%r14),%r13",
                        "63eaef0: 4d 8b 2e mov (%r14),%r13",
                        GOOD + "\n",
                        "63EAEF0:\t4d 8b 2e \tmov    (%r14),%r13",
                        123, None):
                with self.subTest(bad=bad):
                    with self.assertRaises(ValueError):
                        ins.parse_line(bad)
            lines, _strict = ins.objdump_lines(0x63EAEF0, 0x63EAF7E)
            first = next(i for i, l in enumerate(lines)
                         if ins.parse_line(l) is not None)
            with self.assertRaises(ValueError):
                ins._strict_tuples(lines[:-1] + [lines[first]])  # reorder
            with self.assertRaises(ValueError):
                ins._strict_tuples(lines[:first + 1]
                                   + lines[first + 2:])  # gap
            with self.assertRaises(ValueError):
                ins._strict_tuples(lines + [lines[first]])  # duplicate
            with self.assertRaises(ValueError):
                ins._strict_tuples([GOOD, " 63eaef4:\t00 00 "])

    def test_objdump_range_identity(self):
        for args in ((True, 0x63EAF7E), (0x63EAEF0, "x"),
                     (0x63EAF7E, 0x63EAEF0), (0x63EAEF0, 0x63EAF7F),
                     (0x63EAEF0, 0x63EAEF1), (ins.SMALL, 0x63EB79F)):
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
        # Any REX 0x40..0x4f is the original census semantics;
        # 0x3f/0x50 are not counted.
        for rex in (0x40, 0x41, 0x48, 0x49, 0x4C, 0x4D, 0x4F):
            lea[j] = rex
            self.assertEqual(ins._scan_lea(bytes(lea), text_addr, SR),
                             [text_addr + j], hex(rex))
        for rex in (0x3F, 0x50):
            lea[j] = rex
            self.assertEqual(ins._scan_lea(bytes(lea), text_addr, SR),
                             [], hex(rex))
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
            [(SR, SR + 308)])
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
            # check(cond, msg): exact bool/str, failures recorded.
            self.assertTrue(ins.check(True, "positive control"))
            before = list(ins.failures)
            self.assertFalse(ins.check(False, "recorded failure"))
            self.assertEqual(ins.failures, before + ["recorded failure"])
            for cond, msg in ((1, "x"), ("false", "x"), (True, 123),
                              (None, "x"), (True, None)):
                with self.assertRaises(ValueError):
                    ins.check(cond, msg)
            self.assertEqual(ins.failures, before + ["recorded failure"])
            for msg in (123, None, b"x", ["x"]):
                with self.assertRaises(ValueError):
                    ins.fail(msg)
            with self.assertRaises(SystemExit):
                ins.fail("checked fact")
            for args in ((True, 1), (SR, True), (SR, 0),
                         (SR, -1), ("0x63ead50", 1)):
                with self.assertRaises((TypeError, ValueError)):
                    ins.read_va(*args)
            # Merged off(va) shape: exact int va (bool aliased
            # 1), va below 0x1000 refused instead of a negative
            # tail-slice offset.
            self.assertEqual(ins.off(0x1000), 0)
            self.assertEqual(ins.off(SR), SR - 0x1000)
            for bad_va in (True, 4096.0, "0x1000", None):
                with self.assertRaisesRegex(TypeError, "exact int va"):
                    ins.off(bad_va)
            for bad_va in (0, 0x800, 0xFFF):
                with self.assertRaisesRegex(ValueError, "below 0x1000"):
                    ins.off(bad_va)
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
            # small_lock tiles exactly; dropping/reordering a
            # line or truncating the hex claim is refused.
            lines, strict = ins.objdump_lines(0x63EAEF0, 0x63EAF7E)
            self.assertEqual(strict, 33)
            claimed = ins._hex_bytes(
                (PACKET / "small_lock.hex").read_bytes(),
                "small_lock.hex")
            rows = ins._exhibit_tuples(lines, 0x63EAEF0, 0x63EAF7E,
                                       claimed)
            self.assertEqual(len(rows), 33)
            self.assertEqual(rows[0][1], "4d 8b 2e")
            first = next(i for i, l in enumerate(lines)
                         if ins.parse_line(l) is not None)
            with self.assertRaises(ValueError):
                ins._exhibit_tuples(lines[:first + 1] + lines[first + 2:],
                                    0x63EAEF0, 0x63EAF7E, claimed)
            with self.assertRaises(ValueError):
                ins._exhibit_tuples(
                    lines[:first] + [lines[first + 1], lines[first]]
                    + lines[first + 2:],
                    0x63EAEF0, 0x63EAF7E, claimed)
            with self.assertRaises(ValueError):
                ins._exhibit_tuples(lines, 0x63EAEF0, 0x63EAF7F,
                                    claimed[:-1])
            with self.assertRaises(ValueError):
                ins._exhibit_tuples(
                    [l.replace("\t4d", "\t4e", 1) for l in lines],
                    0x63EAEF0, 0x63EAF7E, claimed)

    def test_key_tables_controls(self):
            self.assertEqual(len(ins.KEY_BYTES), 46)
            self.assertEqual(len(ins.KEY_CALLS), 16)
            self.assertEqual(len(ins.MANIFEST_NAMES), 14)
            self.assertIn((ins.SMALL, "f30f1efa", "small endbr64"),
                          ins.KEY_BYTES)
            self.assertIn((0x63EB586, "c3", "small main ret"),
                          ins.KEY_BYTES)
            self.assertIn((0x63EC0AE, "c3", "large main ret"),
                          ins.KEY_BYTES)
            self.assertEqual(
                sum(stop - start for _n, start, stop, _s in ins.EXCERPTS),
                412)
            # text_bytes/sections keep their exact merged shapes.
            data = bytes(range(256)) * 32
            self.assertEqual(ins.text_bytes(data, 0x1000, 2),
                             b"\x00\x01")
            for va, n in ((0x1000, 0), (True, 1), (0x1000, True)):
                with self.assertRaisesRegex(TypeError, "exact int va"):
                    ins.text_bytes(data, va, n)
            for va, n in ((0, 2), (0x1000 + len(data) - 1, 2)):
                with self.assertRaisesRegex(ValueError, "out of bounds"):
                    ins.text_bytes(data, va, n)
            secs = ins.sections(synthetic_elf())
            self.assertEqual(secs[".text"], (1, 0x1000, 0x100))
            self.assertEqual(secs[".rela.dyn"][0], 4)
            with self.assertRaises(ValueError):
                ins.sections(b"\x7fELF" + b"\x00" * 40)
            for bad_image in (bytearray(synthetic_elf()),
                              memoryview(synthetic_elf())):
                with self.assertRaisesRegex(
                        ValueError, "exact bytes data"):
                    ins.sections(bad_image)

    def test_neighbour_and_fde_identity(self):
            # Neighbour table: exact labels/ranges, malformed or
            # re-spelled ranges refused, overlap refused via fail.
            self.assertEqual(ins.check_neighbours(), 12)
            self.assertEqual(
                ins.check_neighbours({"other": (0x1000, 0x1010)}), 1)
            self.assertEqual(ins.check_neighbours({}), 0)
            for bad in ({"a": (0x1010, 0x1000)},
                        {"a": (True, 0x1010)},
                        {"a": (4096.0, 0x1010)},
                        {"a": ("0x1000", 0x1010)},
                        {"a": [0x1000, 0x1010]},
                        {"a": (0x1000,)},
                        {1: (0x1000, 0x1010)},
                        []):
                with self.assertRaises(ValueError):
                    ins.check_neighbours(bad)
            with self.assertRaises(SystemExit):
                ins.check_neighbours({"a": (0x63EAEF0,
                                            0x63EAEF0 + 0x10)})
            # Exhibit row extraction over tiled exhibit lines:
            # calls and jump targets read exactly, no ret inside
            # the excerpts.
            rets, calls, jumps = ins._exhibit_rows()
            self.assertEqual(rets, [])
            self.assertEqual(sorted(calls), sorted(ins.INTERNAL_CALLS))
            self.assertEqual(dict(jumps), ins.EXHIBIT_JUMPS)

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
            self.assertEqual(
                rec["census"]["small_flush"]["direct_e8"][0],
                "0x6351525")
            self.assertEqual(
                [e["file"] for e in rec["excerpts"]],
                ["small_lock.hex", "large_gate.hex",
                 "push_large.hex", "large_tail.hex"])
            with self.assertRaises(ValueError):
                ins._parse_json(b'{"a":1,"a":1}', "records", exact=True)
            self.assertEqual(
                json.loads(json.dumps(rec))["excerpts"][0]
                ["bytes"], 142)


if __name__ == "__main__":
    unittest.main()
