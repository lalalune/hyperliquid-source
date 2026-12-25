#!/usr/bin/env python3
"""Identity tests for tools/node115_lu_entryprobe.py.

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
PACKET = ROOT / "research" / "work-items" / "RE-001-node115-lu-entryprobe"


def load_tool():
    spec = importlib.util.spec_from_file_location(
        "node115_lu_entryprobe",
        ROOT / "tools" / "node115_lu_entryprobe.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ins = load_tool()
GOOD = "63b9680:\tf3 0f 1e fa\tendbr64"
TAIL = 0x63B9680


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
    loc = TAIL - (0x401800 + field)
    fde = struct.pack("<IIiI", 12, len(cie) + 4, loc, 12)
    return cie + fde + b"\x00" * 4


class IdentityTests(unittest.TestCase):
    def test_packet_records_manifest_controls(self):
        raw = (PACKET / "records.json").read_bytes()
        rec = ins._validate_records(ins._read_records(raw))
        self.assertEqual(rec["target"]["sha256"], ins.EXPECT_SHA)
        self.assertEqual(rec["census"]["E8"],
                         ["0x63d8717", "0x63d8874"])
        self.assertEqual(rec["exhibits"]["pb_probe"]["bytes"], 12)
        self.assertEqual(rec["exhibits"]["pb_probe"]["strict"], 4)
        self.assertEqual(len(rec["exhibits"]), 1)
        self.assertEqual(rec["fde"]["rets"], ["0x63b968b"])
        man = (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8")
        entries = ins._manifest_entries(man)
        self.assertEqual([n for _d, n in entries], ins.MANIFEST_NAMES)
        self.assertEqual(len(entries), 8)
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
        self.assertEqual((total_b, total_s), (12, 4))

    def test_packet_census_controls(self):
        rec = packet_records()
        self.assertEqual(
            [int(s, 16) for s in rec["census"]["E8"]],
            ins.CENSUS[TAIL][0])
        self.assertEqual(ins.CENSUS[TAIL],
                         ([0x63D8717, 0x63D8874], []))
        self.assertEqual(
            sum(len(pair[0]) for pair in ins.CENSUS.values()), 2)
        self.assertEqual(len(ins.KEY_CALLS), 2)
        self.assertIn((0x63D8874, TAIL), ins.KEY_CALLS)
        # Key bytes that fall inside an excerpt match its hex.
        for va, hx in ins.KEY_BYTES:
            for name, start, stop, _s in ins.EXCERPTS:
                if start <= va and va + len(hx) // 2 <= stop:
                    claimed = ins._hex_bytes(
                        (PACKET / (name + ".hex")).read_bytes(), name)
                    self.assertEqual(
                        claimed[va - start:va - start + len(hx) // 2]
                        .hex(), hx, hex(va))
        # Excerpts are pairwise disjoint.
        spans = sorted((s, e) for _n, s, e, _x in ins.EXCERPTS)
        for (_s1, e1), (s2, _e2) in zip(spans, spans[1:]):
            self.assertLessEqual(e1, s2)
        # Probe bytes: single ret, zero calls, exact key slices.
        claimed = ins._hex_bytes(
            (PACKET / "pb_probe.hex").read_bytes(), "pb_probe.hex")
        self.assertEqual(claimed.hex(), "f30f1efa48833f000f94c0c3")
        self.assertEqual(claimed.count(b"\xc3"), 1)
        self.assertNotIn(0xE8, claimed)

    def test_records_reader_tamper(self):
        for raw in (b'{"a":1,"a":2}', b'{"a":NaN}',
                    b'{"a":Infinity}', b'{"a":12.0}', b'{"a":null}',
                    b'{"a":false}', b'[1,2]',
                    b'{"a":1} trailing'):
            with self.subTest(raw=raw):
                with self.assertRaises(ValueError):
                    ins._read_records(raw)
        self.assertEqual(ins._read_records(b'{"a":12}'), {"a": 12})
        rec = packet_records()
        for mutate in (
                lambda r: r["census"].__setitem__(
                    "rela_dyn_entries", 60723.0),
                lambda r: r["census"].__setitem__("E9", [0]),
                lambda r: r["census"]["E8"].__setitem__(
                    0, "0X63D8717"),
                lambda r: r["census"]["E8"].append(
                    r["census"]["E8"][0]),
                lambda r: r.__setitem__("extra", 1),
                lambda r: r["exhibits"]["pb_probe"].__setitem__(
                    "strict", 5),
                lambda r: r["exhibits"]["pb_probe"].__setitem__(
                    "bytes", False),
                lambda r: r["fde"].__setitem__("rets", []),
                lambda r: r["target"].__setitem__("size", 105896032.0),
                lambda r: r["corrections"].__setitem__("#240", "x")):
            bad = copy.deepcopy(rec)
            mutate(bad)
            with self.assertRaises(ValueError):
                ins._validate_records(bad)

    def test_mixed_key_mappings(self):
        for bad in ({1: "a", "b": 2},
                    {"exhibits": {1: "x", "pb_probe": {}}},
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
        self.assertEqual(ins._hex_bytes(b"f30f1efa\n"), b"\xf3\x0f\x1e\xfa")
        for raw in (b"F30F\n", b"f30f extra\n", b"f30f", b"f30\n",
                    b"f30f\n\n", b"", "f30f\n", 123):
            with self.subTest(raw=raw):
                with self.assertRaises(ValueError):
                    ins._hex_bytes(raw)

    def test_insn_line_identity(self):
        self.assertEqual(ins.parse_line(GOOD),
                         ("63b9680", "f3 0f 1e fa", "endbr64", ""))
        self.assertEqual(ins.addr_of(GOOD), TAIL)
        self.assertEqual(ins.mnemonic_of(GOOD), "endbr64")
        for bad in ("063b9680:\tf3 0f 1e fa\tendbr64",
                    "63b9680: f3 0f 1e fa endbr64",
                    "63B9680:\tf3 0f 1e fa\tendbr64",
                    "63b9680:\tf3 0f 1e fa\tendbr64\n",
                    123, None):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    ins.parse_line(bad)
        lines, _strict = ins.objdump_lines(0x63B9680, 0x63B968C)
        with self.assertRaises(ValueError):
            ins._strict_tuples(lines[:-1] + [lines[0]])  # reorder
        with self.assertRaises(ValueError):
            ins._strict_tuples(lines[:2] + lines[3:])  # gap
        with self.assertRaises(ValueError):
            ins._strict_tuples(lines + [lines[-1]])  # duplicate
        with self.assertRaises(ValueError):
            ins._strict_tuples([GOOD, " 63b9689:\t00 00 "])

    def test_objdump_range_identity(self):
        for args in ((True, 0x63B968C), (0x63B9680, "x"),
                     (0x63B968C, 0x63B9680), (TAIL, 0x63B9690),
                     (0x63B9674, 0x63B968C)):
            with self.subTest(args=args):
                with self.assertRaises((TypeError, ValueError)):
                    ins.objdump_lines(*args)

    def test_scan_targets_identity(self):
        text_addr = 0x63A0000
        data = bytearray(0x100)
        i = 0x40
        rel = TAIL - (text_addr + i + 5)
        data[i] = 0xE8
        data[i + 1:i + 5] = struct.pack("<i", rel)
        data[-2] = 0xE8  # truncated tail candidate: no struct.error
        self.assertEqual(
            ins.scan_targets(bytes(data), text_addr, 0xE8, TAIL),
            [text_addr + i])
        self.assertEqual(
            ins.scan_targets(bytearray(data), text_addr, 0xE9, TAIL),
            [])
        lea = bytearray(0x100)
        j = 0x20
        lea[j:j + 3] = bytes([0x49, 0x8D, 0x05])
        lea[j + 3:j + 7] = struct.pack(
            "<i", TAIL - (text_addr + j + 7))
        lea[-3:] = bytes([0x4D, 0x8D, 0x3D])
        self.assertEqual(ins._scan_lea(bytes(lea), text_addr, TAIL),
                         [text_addr + j])
        for bad_data, bad_op in ((bytes(data), True),
                                 (bytes(data), 0x90),
                                 ("e8", 0xE8), (123, 0xE8)):
            with self.assertRaises(ValueError):
                ins.scan_targets(bad_data, text_addr, bad_op, TAIL)
        with self.assertRaises(ValueError):
            ins.scan_targets(bytes(data), True, 0xE8, TAIL)
        with self.assertRaises(ValueError):
            ins.scan_targets(bytes(data), text_addr, 0xE8, "probe")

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
            [(TAIL, TAIL + 12)])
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
        for name, ok, detail in ((123, True, ""), ("x", 1, ""),
                                 ("x", "false", ""), ("x", True, 123),
                                 (None, True, "")):
            with self.assertRaises(TypeError):
                ins.check(name, ok, detail)
        before = len(ins.failures)
        ins.check("checked fact", False)
        self.assertEqual(ins.failures[before:], ["checked fact"])
        with self.assertRaises(ValueError):
            ins._require(False, "checked fact")
        for args in ((True, 1), (TAIL, True), (TAIL, 0),
                     (TAIL, -1), ("0x63b9680", 1)):
            with self.assertRaises((TypeError, ValueError)):
                ins.read_va(*args)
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
            ins.KEY_CALLS = saved + [saved[0]]
            with self.assertRaises(ValueError):
                ins._validate_tables()
        finally:
            ins.KEY_CALLS = saved
        ins._validate_tables()

    def test_exhibit_tiling_identity(self):
        # This packet's exhibit has no continuation lines; tiling
        # is exact: dropping, reordering or mis-addressing a line
        # is refused, as is a continuation with no instruction.
        lines, strict = ins.objdump_lines(0x63B9680, 0x63B968C)
        self.assertEqual(strict, 4)
        claimed = ins._hex_bytes(
            (PACKET / "pb_probe.hex").read_bytes(), "pb_probe.hex")
        rows = ins._exhibit_tuples(lines, 0x63B9680, 0x63B968C,
                                   claimed)
        self.assertEqual([row[0] for row in rows],
                         ["63b9680", "63b9684", "63b9688", "63b968b"])
        with self.assertRaises(ValueError):
            ins._exhibit_tuples(lines[:-1], 0x63B9680, 0x63B968C,
                                claimed)
        bad = [line.replace("63b968b", "63b968c") for line in lines]
        with self.assertRaises(ValueError):
            ins._exhibit_tuples(bad, 0x63B9680, 0x63B968C, claimed)
        with self.assertRaises(ValueError):
            ins._exhibit_tuples([" 63b9680:\tf3 "],
                                0x63B9680, 0x63B968C, claimed)
        with self.assertRaises(ValueError):
            ins._exhibit_tuples(lines, 0x63B9680, 0x63B968C,
                                claimed[:-1])

    def test_key_tables_controls(self):
        self.assertEqual(len(ins.KEY_BYTES), 4)
        self.assertEqual(len(ins.KEY_CALLS), 2)
        self.assertEqual(len(ins.FDES), 1)
        self.assertIn((0x63B9674, "cc" * 12), ins.KEY_BYTES)
        self.assertEqual(
            sum(stop - start for _n, start, stop, _s in ins.EXCERPTS),
            12)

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
        self.assertEqual(rec["census"]["rela_dyn_entries"], 60723)
        self.assertEqual(rec["target"]["upstream_main"], "05bc2de30")
        with self.assertRaises(ValueError):
            ins._parse_json(b'{"a":1,"a":1}', "records", exact=True)
        self.assertEqual(
            json.loads(json.dumps(rec))["census"]["E8"],
            ["0x63d8717", "0x63d8874"])

if __name__ == "__main__":
    unittest.main()
