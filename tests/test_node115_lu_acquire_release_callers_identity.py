#!/usr/bin/env python3
"""Identity tests for tools/node115_lu_acquire_release_callers.py.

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
PACKET = ROOT / "research" / "work-items" / "RE-001-node115-lu-acquire-release-callers"


def load_tool():
    spec = importlib.util.spec_from_file_location(
        "node115_lu_acquire_release_callers",
        ROOT / "tools" / "node115_lu_acquire_release_callers.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ins = load_tool()
GOOD = " 2ac0f60:\t41 57                \tpush   r15"
SR = 0x2AC0F60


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
    fde = struct.pack("<IIiI", 12, len(cie) + 4, loc, 80)
    return cie + fde + b"\x00" * 4


class IdentityTests(unittest.TestCase):
    def test_packet_records_manifest_controls(self):
            raw = (PACKET / "records.json").read_bytes()
            rec = ins._validate_records(ins._read_records(raw))
            self.assertEqual(rec["binary"]["sha256"], ins.EXPECT_SHA)
            self.assertEqual(rec["binary"]["size"], ins.EXPECT_SIZE)
            for name, target, slot, sites in (
                    ("acquire", "0x4fac710", "0x64e7338", 2),
                    ("release", "0x4fb52e0", "0x64e7290", 11)):
                census = rec["census"][name]
                self.assertEqual(census["target"], target)
                self.assertEqual(census["got_slot"], slot)
                self.assertEqual(census["direct_e8_callers"], [])
                self.assertEqual(census["e9_tail_jumps"], [])
                self.assertEqual(census["lea_address_taken"], [])
                self.assertEqual(census["absolute_data_refs"], [])
                self.assertEqual(len(census["got_call_sites"]), sites)
                self.assertEqual(
                    [int(x, 16) for x in census["got_call_sites"]],
                    [va for va, _hx, got_slot, got_name
                     in ins.GOT_SPOTS if got_name == name])
            self.assertEqual(
                len(rec["census"]["wrapper_direct_e8_callers"]), 12)
            self.assertEqual(sorted(rec["excerpts"]),
                             ["acquire_a", "release_a", "wrapper"])
            self.assertEqual(rec["excerpts"]["wrapper"]["bytes"], 80)
            self.assertEqual(rec["relocations_relative"],
                             {"0x64e7208": "0x5a8c110",
                              "0x64e7270": "0x5a8c9f0",
                              "0x64e7278": "0x5a8e3c0",
                              "0x64e7290": "0x4fb52e0",
                              "0x64e7338": "0x4fac710"})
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
        self.assertEqual((total_b, total_s), (255, 53))

    def test_packet_census_controls(self):
            rec = packet_records()
            self.assertEqual(sorted(ins.CENSUS),
                             [ins.ACQUIRE, ins.RELEASE])
            for target, pair in ins.CENSUS.items():
                self.assertEqual(pair, ([], []), hex(target))
            self.assertEqual(
                [int(x, 16) for x in
                 rec["census"]["wrapper_direct_e8_callers"]],
                [site for site, _fde in ins.WRAPPER_CALLERS])
            self.assertEqual(len(ins.KEY_CALLS), 13)
            self.assertIn((0x2ACE421, 0xE8, 0x2D4E9C0,
                           "error-log call"), ins.KEY_CALLS)
            self.assertEqual(
                [row[2] for row in ins.KEY_CALLS[1:]],
                [ins.WRAPPER] * 12)
            self.assertEqual(ins.LEAS, [])
            self.assertEqual(len(ins.RIP_TARGETS), 15)
            self.assertEqual(len(ins.GOT_SPOTS), 13)
            for va, hx, slot, _name in ins.GOT_SPOTS:
                disp = struct.unpack("<i", bytes.fromhex(hx)[2:6])[0]
                self.assertEqual(va + 6 + disp, slot, hex(va))
                self.assertTrue(any(
                    lo <= va < hi
                    for lo, hi in ins.CALLER_FDES.items()), hex(va))
            for site, fde in ins.WRAPPER_CALLERS:
                self.assertTrue(fde <= site < ins.CALLER_FDES[fde],
                                hex(site))
            # Key bytes that fall inside an excerpt match its hex.
            for va, hx in ins.KEY_BYTES:
                for name, start, stop, _s in ins.EXCERPTS:
                    if start <= va and va + len(hx) // 2 <= stop:
                        claimed = ins._hex_bytes(
                            (PACKET / (name + ".hex")).read_bytes(), name)
                        self.assertEqual(
                            claimed[va - start:va - start + len(hx) // 2]
                            .hex(), hx, hex(va))
            # Excerpts are pairwise disjoint and disjoint from prior
            # ranges; the wrapper excerpt is its whole FDE.
            spans = sorted((s, e) for _n, s, e, _x in ins.EXCERPTS)
            for (_s1, e1), (s2, _e2) in zip(spans, spans[1:]):
                self.assertLessEqual(e1, s2)
            for start, stop in spans:
                for lo, hi in ins.PRIOR_RANGES:
                    self.assertTrue(stop <= lo or start >= hi)
            by_name = {n: (s, e) for n, s, e, _x in ins.EXCERPTS}
            self.assertEqual(by_name["wrapper"], (SR, 0x2AC0FB0))
            self.assertEqual(by_name["acquire_a"],
                             (0x2ACE08B, 0x2ACE0EC))
            self.assertEqual(by_name["release_a"],
                             (0x2ACEB52, 0x2ACEBA0))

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
                    lambda r: r["census"]["acquire"].__setitem__(
                        "got_call_sites", []),
                    lambda r: r["census"]["release"]["got_call_sites"]
                    .__setitem__(0, "0X2AA5A79"),
                    lambda r: r["excerpts"]["wrapper"].__setitem__(
                        "bytes", 80.0),
                    lambda r: r["excerpts"]["acquire_a"].__setitem__(
                        "strict_instructions", True),
                    lambda r: r["caller_fdes"]["0x2ac0f60"]
                    .__setitem__("size", 79),
                    lambda r: r.__setitem__("extra", 1),
                    lambda r: r["strings"].__setitem__(
                        "0x6056b2", "node_stream"),
                    lambda r: r["relocations_relative"].__setitem__(
                        "0x64e7338", "0x4fac711")):
                bad = copy.deepcopy(rec)
                mutate(bad)
                with self.assertRaises(ValueError):
                    ins._validate_records(bad)

    def test_mixed_key_mappings(self):
        for bad in ({1: "a", "b": 2},
                    {"excerpts": [{1: "x", "file": "wrapper.hex"}]},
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
                             ("2ac0f60", "41 57", "push", "r15"))
            self.assertEqual(ins.addr_of(GOOD), SR)
            self.assertEqual(ins.mnemonic_of(GOOD), "push")
            for bad in ("02ac0f60:\t41 57\tpush   r15",
                        "2ac0f60: 41 57 push r15",
                        " 2ac0f60:\t41 57                \tpush   r15\n",
                        "2AC0F60:\t41 57 \tpush   r15",
                        123, None):
                with self.subTest(bad=bad):
                    with self.assertRaises(ValueError):
                        ins.parse_line(bad)
            lines, _strict = ins.objdump_lines(0x2AC0F60, 0x2AC0FB0)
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
                ins._strict_tuples([GOOD, " 2ac0f63:\t00 00 "])

    def test_objdump_range_identity(self):
        for args in ((True, 0x2AC0FB0), (0x2AC0F60, "x"),
                     (0x2AC0FB0, 0x2AC0F60), (SR, 0x2AC0FB1),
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
        lea[j:j + 3] = bytes([0x48, 0x8D, 0x05])
        lea[j + 3:j + 7] = struct.pack(
            "<i", SR - (text_addr + j + 7))
        lea[-3:] = bytes([0x4C, 0x8D, 0x3D])
        self.assertEqual(ins._scan_lea(bytes(lea), text_addr, SR),
                         [text_addr + j])
        # REX 4c/49 are outside the original census semantics
        # (REX 48 only), so neither form is counted.
        lea[j] = 0x4C
        self.assertEqual(ins._scan_lea(bytes(lea), text_addr, SR), [])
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
            [(SR, SR + 80)])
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
                         (SR, -1), ("0x2ac0f60", 1)):
                with self.assertRaises((TypeError, ValueError)):
                    ins.read_va(*args)
            self.assertEqual(ins.va_to_off(SR), SR - 0x1000)
            for bad_va in (True, 1.5, "0x2ac0f60", 0xFFF, None):
                with self.assertRaises((TypeError, ValueError)):
                    ins.va_to_off(bad_va)
            # Merged text_bytes() shape: exact int va and n
            # (bool aliased 1, float/str/None crashed or aliased),
            # va below 0x1000 and negative n refused, n == 0 empty.
            data = bytes(range(256)) * 20
            self.assertEqual(ins.text_bytes(data, 0x1000, 4), data[0:4])
            self.assertEqual(ins.text_bytes(data, 0x1000, 0), b"")
            for args in ((True, 4), (4096.0, 4), ("4096", 4),
                         (None, 4), (0x1000, True), (0x1000, 4.0),
                         (0x1000, "4"), (0x1000, None)):
                with self.assertRaisesRegex(TypeError, "exact int"):
                    ins.text_bytes(data, *args)
            for args in ((0, 4), (0xFFF, 4), (0x1000, -1)):
                with self.assertRaisesRegex(
                        ValueError, "va >= 0x1000 and n >= 0"):
                    ins.text_bytes(data, *args)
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
            # check() shape: exact int va, non-empty exact bytes
            # want, exact str label.
            for args in ((True, b"\xc3", "ret"), (SR, b"", "ret"),
                         (SR, "c3", "ret"), (SR, b"\xc3", 123),
                         (SR, bytearray(b"\xc3"), "ret")):
                with self.assertRaises(TypeError):
                    ins.check(*args, data=b"\x00" * 0x100)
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
            # wrapper tiles exactly (headers and label included);
            # dropping/reordering a line or truncating the hex claim
            # is refused.
            lines, strict = ins.objdump_lines(0x2AC0F60, 0x2AC0FB0)
            self.assertEqual(strict, 27)
            claimed = ins._hex_bytes(
                (PACKET / "wrapper.hex").read_bytes(), "wrapper.hex")
            rows = ins._exhibit_tuples(lines, 0x2AC0F60, 0x2AC0FB0,
                                       claimed)
            self.assertEqual(len(rows), 27)
            self.assertEqual(rows[0][1], "41 57")
            first = next(i for i, l in enumerate(lines)
                         if ins.parse_line(l) is not None)
            with self.assertRaises(ValueError):
                ins._exhibit_tuples(lines[:first + 1] + lines[first + 2:],
                                    0x2AC0F60, 0x2AC0FB0, claimed)
            with self.assertRaises(ValueError):
                ins._exhibit_tuples(
                    lines[:first] + [lines[first + 1], lines[first]]
                    + lines[first + 2:],
                    0x2AC0F60, 0x2AC0FB0, claimed)
            with self.assertRaises(ValueError):
                ins._exhibit_tuples(lines, 0x2AC0F60, 0x2AC0FB0,
                                    claimed[:-1])
            with self.assertRaises(ValueError):
                ins._exhibit_tuples(
                    [l.replace("\t41", "\t42", 1) for l in lines],
                    0x2AC0F60, 0x2AC0FB0, claimed)

    def test_key_tables_controls(self):
            self.assertEqual(len(ins.KEY_BYTES), 31)
            self.assertEqual(len(ins.KEY_CALLS), 13)
            self.assertEqual(len(ins.RIP_TARGETS), 15)
            self.assertEqual(len(ins.LEAS), 0)
            self.assertEqual(len(ins.GOT_SPOTS), 13)
            self.assertEqual(len(ins.JE_SITES), 2)
            self.assertEqual(len(ins.WRAPPER_CALLERS), 12)
            self.assertEqual(len(ins.STRINGS), 3)
            self.assertEqual(len(ins.PRIOR_RANGES), 4)
            self.assertEqual(len(ins.MANIFEST_NAMES), 12)
            self.assertIn((0x2AC0F8F, "c3"), ins.KEY_BYTES)
            self.assertIn((0x2AC0F84, "ff25ee62a203"), ins.KEY_BYTES)
            self.assertEqual(
                sum(stop - start for _n, start, stop, _s in ins.EXCERPTS),
                255)

    def test_ff15_and_absolute_identity(self):
            text_addr = 0x63B0000
            slot = ins.ACQ_SLOT
            data = bytearray(0x100)
            for i in (0x10, 0x40):
                data[i:i + 2] = b"\xff\x15"
                data[i + 2:i + 6] = struct.pack(
                    "<i", slot - (text_addr + i + 6))
            data[-3:-1] = b"\xff\x15"  # truncated tail candidate
            self.assertEqual(
                ins._scan_ff15(bytes(data), text_addr, slot),
                [text_addr + 0x10, text_addr + 0x40])
            self.assertEqual(
                ins._scan_ff15(bytearray(data), text_addr, ins.REL_SLOT),
                [])
            for bad in (("x", text_addr, slot), (bytes(data), True, slot),
                        (bytes(data), text_addr, "slot")):
                with self.assertRaises(ValueError):
                    ins._scan_ff15(*bad)
            # Absolute references: synthetic sections, exact spans.
            image = bytearray(0x2000)
            image[0x1000:0x1008] = struct.pack("<Q", SR)
            sections = {name: (0x400000 + i * 0x100, 0x1000, 0x10, 0)
                        for i, name in enumerate(ins.ABS_SECTIONS)}
            hits = ins._absolute_refs(bytes(image), sections, SR)
            self.assertEqual(len(hits), len(ins.ABS_SECTIONS))
            self.assertEqual(ins._absolute_refs(bytes(image), sections,
                                                ins.RELEASE), [])
            del sections[".rodata"]
            with self.assertRaises(ValueError):
                ins._absolute_refs(bytes(image), sections, SR)
            sections = {name: (0x400000, 0x1FF8, 0x10, 0)
                        for name in ins.ABS_SECTIONS}
            with self.assertRaises(ValueError):
                ins._absolute_refs(bytes(image), sections, SR)
            with self.assertRaises(ValueError):
                ins._absolute_refs("x", sections, SR)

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
                rec["census"]["acquire"]["got_call_sites"],
                ["0x2ace0be", "0x2ad20da"])
            self.assertEqual(rec["census"]["acquire"]["direct_e8_callers"],
                             [])
            with self.assertRaises(ValueError):
                ins._parse_json(b'{"a":1,"a":1}', "records", exact=True)
            self.assertEqual(
                json.loads(json.dumps(rec))["excerpts"]["wrapper"]["bytes"],
                80)


if __name__ == "__main__":
    unittest.main()
