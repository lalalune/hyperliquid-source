#!/usr/bin/env python3
"""Identity tests for tools/node115_lu_record_reset.py.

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
PACKET = ROOT / "research" / "work-items" / "RE-001-node115-lu-record-reset"


def load_tool():
    # The tool imports node115_prior_corpus from its own
    # directory, exactly as when run as a script; lend it that
    # path for the load and restore sys.path afterwards.
    tools = str(ROOT / "tools")
    added = tools not in sys.path
    if added:
        sys.path.insert(0, tools)
    try:
        spec = importlib.util.spec_from_file_location(
            "node115_lu_record_reset",
            ROOT / "tools" / "node115_lu_record_reset.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    finally:
        if added:
            sys.path.remove(tools)


ins = load_tool()
GOOD = "63bf7f0:\tf3 0f 1e fa          \tendbr64"
SR = 0x63BF7F0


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
    fde = struct.pack("<IIiI", 12, len(cie) + 4, loc, 77)
    return cie + fde + b"\x00" * 4


class IdentityTests(unittest.TestCase):
    def test_packet_records_manifest_controls(self):
            raw = (PACKET / "records.json").read_bytes()
            rec = ins._validate_records(ins._read_records(raw))
            self.assertEqual(rec["census"]["sites"],
                             [hex(s) for s in ins.EXPECTED_E8])
            self.assertEqual(rec["census"]["e8_to_work_function"], 18)
            self.assertEqual(rec["census"]["e9_to_work_function"], 0)
            self.assertIs(rec["function"]["entry_ignores_tag"], True)
            self.assertEqual(sorted(rec["exhibits"]),
                             ["wk_copy", "wk_entry", "wk_tail",
                              "wk_zero"])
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
        self.assertEqual((total_b, total_s), (77, 22))

    def test_packet_census_controls(self):
            rec = packet_records()
            self.assertEqual(sorted(ins.CENSUS), [ins.FDE_START])
            self.assertEqual(ins.CENSUS[ins.FDE_START],
                             (list(ins.EXPECTED_E8), []))
            self.assertEqual(rec["census"]["sites"],
                             [hex(s) for s in ins.EXPECTED_E8])
            self.assertEqual(rec["census"]["caller_fde"],
                             ["0x63a5bf0", "0x63a6470"])
            self.assertEqual(ins.CENSUS_E8, ins.EXPECTED_E8)
            self.assertEqual(len(ins.CENSUS_E8), 18)
            self.assertEqual(ins.CENSUS_E9, [])
            self.assertEqual(ins.CENSUS_LEA, [])
            self.assertEqual(len(ins.INTERNAL_CALLS), 2)
            self.assertEqual(len(ins.EXHIBIT_CALLS), 2)
            for site, target in ins.EXHIBIT_CALLS.items():
                self.assertEqual(ins.INTERNAL_CALLS[site], target)
                self.assertEqual(target, ins.COPY_HELPER)
            self.assertEqual(len(ins.KEY_CALLS), 2)
            self.assertEqual(ins.RET_SITES, (0x63BF83C,))
            self.assertEqual(ins.FDE_END - ins.FDE_START, 77)
            for va, hx in ins.KEY_BYTES:
                for name, start, stop, _s in ins.EXCERPTS:
                    if start <= va and va + len(hx) // 2 <= stop:
                        claimed = ins._hex_bytes(
                            (PACKET / (name + ".hex")).read_bytes(), name)
                        self.assertEqual(
                            claimed[va - start:va - start + len(hx) // 2]
                            .hex(), hx, hex(va))
            spans = sorted((s, e) for _n, s, e, _x in ins.EXCERPTS)
            # Exhibits tile the whole FDE gaplessly.
            self.assertEqual(spans[0][0], ins.FDE_START)
            self.assertEqual(spans[-1][1], ins.FDE_END)
            for (_s1, e1), (s2, _e2) in zip(spans, spans[1:]):
                self.assertEqual(e1, s2)
            by_name = {n: (s, e) for n, s, e, _x in ins.EXCERPTS}
            self.assertEqual(by_name["wk_entry"], (SR, 0x63BF80C))
            self.assertEqual(by_name["wk_tail"],
                             (0x63BF82E, 0x63BF83D))
            rets, calls, jumps = ins._exhibit_rows()
            self.assertEqual(rets, [0x63BF83C])
            self.assertEqual(calls, sorted(ins.EXHIBIT_CALLS))
            self.assertEqual(len(calls), 2)
            self.assertEqual(dict(jumps), ins.EXHIBIT_JUMPS)
            self.assertEqual(len(jumps), 0)
            # Zero-constant qword: exact bounds, tamper refused.
            image = bytearray(ins.ZERO_CONST + 8)
            ins.check_zero_constant(bytes(image))
            image[ins.ZERO_CONST] = 1
            with self.assertRaises(ValueError):
                ins.check_zero_constant(bytes(image))
            with self.assertRaises(ValueError):
                ins.check_zero_constant(b"\x00" * 16)

    def test_records_reader_tamper(self):
            for raw in (b'{"a":1,"a":2}', b'{"a":NaN}',
                        b'{"a":Infinity}', b'{"a":3.0}',
                        b'{"a":null}', b'[1,2]',
                        b'{"a":1} trailing'):
                with self.subTest(raw=raw):
                    with self.assertRaises(ValueError):
                        ins._read_records(raw)
            self.assertEqual(ins._read_records(b'{"a":3}'), {"a": 3})
            # Recorded booleans parse exactly; the validator
            # below pins their values.
            self.assertEqual(ins._read_records(b'{"a":true}'),
                             {"a": True})
            rec = packet_records()
            for mutate in (
                    lambda r: r["census"]["sites"].__setitem__(
                        0, "0X63A5C46"),
                    lambda r: r["census"]["sites"].__setitem__(
                        0, "0x63a5c47"),
                    lambda r: r["census"].__setitem__(
                        "e8_to_work_function", 18.0),
                    lambda r: r["census"].__setitem__(
                        "e8_to_work_function", True),
                    lambda r: r["exhibits"]["wk_entry"].__setitem__(
                        "bytes", 28.0),
                    lambda r: r["exhibits"]["wk_zero"].__setitem__(
                        "strict", True),
                    lambda r: r["function"].__setitem__(
                        "entry_ignores_tag", False),
                    lambda r: r["function"].__setitem__(
                        "entry_ignores_tag", 1),
                    lambda r: r["function"].__setitem__(
                        "mutex_and_flag_untouched", "true"),
                    lambda r: r.__setitem__("binary_bytes", None),
                    lambda r: r.__setitem__("extra", 1),
                    lambda r: r.__delitem__("census")):
                bad = copy.deepcopy(rec)
                mutate(bad)
                with self.assertRaises(ValueError):
                    ins._validate_records(bad)

    def test_mixed_key_mappings(self):
        for bad in ({1: "a", "b": 2},
                    {"exhibits": [{1: "x", "file": "wk_entry.hex"}]},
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
        self.assertEqual(ins._hex_bytes(b"554889fd\n"),
                         b"\x55\x48\x89\xfd")
        self.assertEqual(ins._hex_bytes(b"55\n"), b"\x55")
        for raw in (b"55 48\n", b"55  48\n", b"5548 \n",
                    b" 5548\n", b"5548\n\n", b"5548",
                    b"5\n", b"554\n", b"55\t48\n", b"",
                    b"554A\n", b"5548 extra\n", "55\n", 123):
            with self.subTest(raw=raw):
                with self.assertRaises(ValueError):
                    ins._hex_bytes(raw)

    def test_insn_line_identity(self):
            self.assertEqual(ins.parse_line(GOOD),
                             ("63bf7f0", "f3 0f 1e fa", "endbr64", ""))
            self.assertEqual(ins.addr_of(GOOD), SR)
            self.assertEqual(ins.mnemonic_of(GOOD), "endbr64")
            self.assertEqual(ins.mnemonic(GOOD), "endbr64")
            self.assertIsNone(ins.jump_target(GOOD))
            for bad in ("063bf7f0:\tf3 0f 1e fa\tendbr64",
                        "63bf7f0: f3 0f 1e fa endbr64",
                        GOOD + "\n",
                        "63BF7F0:\tf3 0f 1e fa\tendbr64",
                        123, None):
                with self.subTest(bad=bad):
                    with self.assertRaises(ValueError):
                        ins.parse_line(bad)
            lines, _strict = ins.objdump_lines(SR, 0x63BF80C)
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
                ins._strict_tuples([GOOD, " 63bf7f2:\t00 00 "])

    def test_objdump_range_identity(self):
        for args in ((True, 0x63BF80C), (SR, "x"),
                     (0x63BF80C, SR), (SR, 0x63BF80D),
                     (SR, SR + 1), (ins.FDE_START, ins.FDE_END)):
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
        # Original loop bound range(text_size - 5): a candidate
        # at len-6 is scanned, one at len-5 is not.
        tail = bytearray(0x100)
        for at, want in ((0xFA, [text_addr + 0xFA]), (0xFB, [])):
            tail[:] = bytes(0x100)
            tail[at] = 0xE8
            tail[at + 1:at + 5] = struct.pack(
                "<i", SR - (text_addr + at + 5))
            self.assertEqual(
                ins.scan_targets(bytes(tail), text_addr, 0xE8, SR),
                want, hex(at))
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
        # REX 48/4c only are the original census semantics;
        # REX 40/41/49/4a/4b/4d/4e/4f/50 are not counted.
        for rex in (0x48, 0x4C):
            lea[j] = rex
            self.assertEqual(ins._scan_lea(bytes(lea), text_addr, SR),
                             [text_addr + j], hex(rex))
        for rex in (0x40, 0x41, 0x49, 0x4A, 0x4B, 0x4D, 0x4E, 0x4F, 0x50):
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
            [(SR, SR + 77)])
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
            # check(name, cond, detail): merged exact shape,
            # exact str detail included.
            ins.check("positive control", True)
            with self.assertRaisesRegex(TypeError, "exact str"):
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
            for bad_detail in (123, b"x", None):
                with self.assertRaisesRegex(TypeError, "exact str"):
                    ins.check("fact", True, bad_detail)
            self.assertEqual(ins.FAILURES, before)
            for msg in (123, None, b"x", ["x"]):
                with self.assertRaises(ValueError):
                    ins.fail(msg)
            with self.assertRaises(SystemExit):
                ins.fail("checked fact")
            for args in ((True, 1), (SR, True), (SR, 0),
                         (SR, -1), ("0x63bf7f0", 1)):
                with self.assertRaises((TypeError, ValueError)):
                    ins.read_va(*args)
            # off_text(va) exact gate: exact int va (bool aliased 1),
            # va below 0x1000 refused instead of a negative
            # tail-slice offset.
            self.assertEqual(ins.off_text(0x1000), 0)
            self.assertEqual(ins.off_text(SR), SR - 0x1000)
            for bad_va in (True, 4096.0, "0x1000", None):
                with self.assertRaisesRegex(TypeError, "exact int va"):
                    ins.off_text(bad_va)
            for bad_va in (0, 0x800, 0xFFF):
                with self.assertRaisesRegex(ValueError, "below 0x1000"):
                    ins.off_text(bad_va)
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
            # main() takes no argv, exactly as the original
            # (its runpy prior-corpus harness passes its own), and
            # fails closed when the image cannot be read.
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
            lines, strict = ins.objdump_lines(0x63BF7F0, 0x63BF80C)
            self.assertEqual(strict, 8)
            claimed = ins._hex_bytes(
                (PACKET / "wk_entry.hex").read_bytes(), "wk_entry.hex")
            rows = ins._exhibit_tuples(lines, 0x63BF7F0, 0x63BF80C,
                                       claimed)
            self.assertEqual(len(rows), 8)
            self.assertEqual(rows[0][1], "f3 0f 1e fa")
            first = next(i for i, l in enumerate(lines)
                         if ins.parse_line(l) is not None)
            with self.assertRaises(ValueError):
                ins._exhibit_tuples(lines[:first + 1] + lines[first + 2:],
                                    0x63BF7F0, 0x63BF80C, claimed)
            with self.assertRaises(ValueError):
                ins._exhibit_tuples(
                    lines[:first] + [lines[first + 1], lines[first]]
                    + lines[first + 2:],
                    0x63BF7F0, 0x63BF80C, claimed)
            with self.assertRaises(ValueError):
                ins._exhibit_tuples(lines, 0x63BF7F0, 0x63BF80D,
                                    claimed[:-1])
            with self.assertRaises(ValueError):
                ins._exhibit_tuples(
                    [l.replace("\tf3", "\tf4", 1) for l in lines],
                    0x63BF7F0, 0x63BF80C, claimed)

    def test_key_tables_controls(self):
            self.assertEqual(len(ins.KEY_BYTES), 7)
            self.assertEqual(len(ins.KEY_CALLS), 2)
            self.assertEqual(len(ins.MANIFEST_NAMES), 14)
            self.assertIn((SR, "f30f1efa"), ins.KEY_BYTES)
            self.assertIn((0x63BF7EE, "cc" * 2), ins.KEY_BYTES)
            self.assertIn((ins.FDE_END, "cc" * 3), ins.KEY_BYTES)
            self.assertIn((0x63BF81E, 0xE8, ins.COPY_HELPER,
                           "copy call record+8"), ins.KEY_CALLS)
            self.assertEqual(
                sum(stop - start for _n, start, stop, _s in ins.EXCERPTS),
                77)
            # off_text/sections keep their exact shapes.
            self.assertEqual(ins.off_text(0x1000), 0)
            self.assertEqual(ins.off_text(SR), SR - 0x1000)
            for bad_va in (True, 4096.0, "0x1000", None):
                with self.assertRaisesRegex(TypeError, "exact int va"):
                    ins.off_text(bad_va)
            for bad_va in (0, 0xFFF, -1):
                with self.assertRaisesRegex(ValueError, "below 0x1000"):
                    ins.off_text(bad_va)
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

    def test_neighbour_and_fde_identity(self):
            # Explicit neighbour table: exact labels/ranges,
            # malformed or re-spelled ranges refused, overlap
            # refused via fail.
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
            with self.assertRaises(ValueError):
                ins.check_neighbours({"a": (SR, SR + 0x10)})
            # Prior-corpus scan semantics preserved: census /
            # cited-only metadata ranges are citations, not
            # claims; a claimed overlapping range records the
            # named failure; malformed records are skipped.
            with tempfile.TemporaryDirectory() as tmp:
                meta = Path(tmp) / "meta" / "records.json"
                meta.parent.mkdir()
                meta.write_text(json.dumps(
                    {"census": {"range": ["0x5c00000", "0x6400000"]},
                     "cited_only_not_claimed":
                         {"fde": [hex(SR), hex(ins.FDE_END)]}}))
                broken = Path(tmp) / "broken" / "records.json"
                broken.parent.mkdir()
                broken.write_text("{not json")
                claim = Path(tmp) / "claim" / "records.json"
                claim.parent.mkdir()
                claim.write_text(json.dumps(
                    {"function": {"range": [hex(SR),
                                            hex(ins.FDE_END)]}}))
                saved_paths = ins.prior_corpus.paths
                saved_verified = ins.prior_corpus.is_verified
                before = list(ins.FAILURES)
                try:
                    ins.prior_corpus.is_verified = lambda root: True
                    ins.prior_corpus.paths = \
                        lambda root: [str(meta), str(broken)]
                    self.assertEqual(ins.check_neighbours(), 2)
                    self.assertEqual(ins.FAILURES, before)
                    ins.prior_corpus.paths = \
                        lambda root: [str(meta), str(claim)]
                    self.assertEqual(ins.check_neighbours(), 2)
                    self.assertEqual(
                        ins.FAILURES,
                        before + ["no neighbour overlap"])
                finally:
                    ins.prior_corpus.paths = saved_paths
                    ins.prior_corpus.is_verified = saved_verified
                    ins.FAILURES[:] = before
            # Exhibit row extraction over tiled exhibit lines.
            rets, calls, jumps = ins._exhibit_rows()
            self.assertEqual(rets, [0x63BF83C])
            self.assertEqual(calls, sorted(ins.EXHIBIT_CALLS))
            self.assertEqual(dict(jumps), ins.EXHIBIT_JUMPS)
            self.assertEqual(jumps, [])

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
            self.assertEqual(rec["census"]["sites"],
                             [hex(s) for s in ins.EXPECTED_E8])
            self.assertEqual(sorted(rec["exhibits"]),
                             ["wk_copy", "wk_entry", "wk_tail",
                              "wk_zero"])
            with self.assertRaises(ValueError):
                ins._parse_json(b'{"a":1,"a":1}', "records", exact=True)
            self.assertEqual(
                json.loads(json.dumps(rec))["exhibits"]["wk_entry"]
                ["bytes"], 28)


if __name__ == "__main__":
    unittest.main()
