#!/usr/bin/env python3
"""Identity tests for tools/node115_lu_chain.py.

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
PACKET = ROOT / "research" / "work-items" / "RE-001-node115-lu-chain"


def load_tool():
    spec = importlib.util.spec_from_file_location(
        "node115_lu_chain",
        ROOT / "tools" / "node115_lu_chain.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ins = load_tool()
GOOD = "63b1b60:\t41 57\tpush   %r15"
CHAIN = 0x63B1B60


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
    loc = CHAIN - (0x401800 + field)
    fde = struct.pack("<IIiI", 12, len(cie) + 4, loc, 506)
    return cie + fde + b"\x00" * 4


class IdentityTests(unittest.TestCase):
    def test_packet_records_manifest_controls(self):
        raw = (PACKET / "records.json").read_bytes()
        rec = ins._validate_records(ins._read_records(raw))
        self.assertEqual(rec["binary_sha256"], ins.EXPECT_SHA)
        self.assertEqual(rec["census"]["chain_e8_count"], 3)
        self.assertEqual(rec["census"]["chain_e9_count"], 0)
        self.assertEqual(rec["census"]["rela_dyn_entries"], 60723)
        self.assertEqual(rec["total_exhibit_bytes"], 227)
        self.assertEqual(rec["total_strict_instrs"], 61)
        self.assertEqual(len(rec["exhibits"]), 5)
        self.assertEqual(rec["chain_fde"]["size_bytes"], 506)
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
        self.assertEqual((total_b, total_s), (227, 61))

    def test_packet_census_controls(self):
        rec = packet_records()
        self.assertEqual(
            [int(s, 16) for s in rec["census"]["chain_e8"]],
            ins.CENSUS[CHAIN][0])
        self.assertEqual(
            [int(s, 16) for s in rec["census"]["chain_e9"]],
            ins.CENSUS[CHAIN][1])
        self.assertEqual(rec["census"]["chain_lea"], [])
        self.assertEqual(rec["census"]["chain_got"], [])
        self.assertEqual(
            sum(len(pair[0]) for pair in ins.CENSUS.values()), 3)
        self.assertEqual(len(ins.KEY_CALLS), 14)
        self.assertIn((0x63B3A1A, 0xE8, CHAIN,
                       "census hand-on single call"), ins.KEY_CALLS)
        # Key bytes that fall inside an excerpt match its hex.
        for va, hx in ins.KEY_BYTES:
            for name, start, stop, _s in ins.EXCERPTS:
                if start <= va and va + len(hx) // 2 <= stop:
                    claimed = ins._hex_bytes(
                        (PACKET / (name + ".hex")).read_bytes(), name)
                    self.assertEqual(
                        claimed[va - start:va - start + len(hx) // 2]
                        .hex(), hx, hex(va))
        # Excerpts are disjoint and contained in the chain FDE.
        spans = sorted((s, e) for _n, s, e, _x in ins.EXCERPTS)
        for (_s1, e1), (s2, _e2) in zip(spans, spans[1:]):
            self.assertLessEqual(e1, s2)
        for start, stop in spans:
            self.assertGreaterEqual(start, CHAIN)
            self.assertLessEqual(stop, 0x63B1D5A)

    def test_records_reader_tamper(self):
        for raw in (b'{"a":1,"a":2}', b'{"a":NaN}',
                    b'{"a":Infinity}', b'{"a":3.0}',
                    b'{"a":false}', b'{"a":null}', b'[1,2]',
                    b'{"a":1} trailing'):
            with self.subTest(raw=raw):
                with self.assertRaises(ValueError):
                    ins._read_records(raw)
        self.assertEqual(ins._read_records(b'{"a":3}'), {"a": 3})
        rec = packet_records()
        for mutate in (
                lambda r: r["census"].__setitem__(
                    "chain_e8_count", 3.0),
                lambda r: r["census"].__setitem__(
                    "chain_e9_count", True),
                lambda r: r["census"]["chain_e8"].__setitem__(
                    0, "0X63B2734"),
                lambda r: r["census"]["chain_e8"].__setitem__(
                    1, r["census"]["chain_e8"][0]),
                lambda r: r.__setitem__("extra", 1),
                lambda r: r["exhibits"][0].__setitem__(
                    "strict_instrs", 14),
                lambda r: r["chain_fde"].__setitem__(
                    "size_bytes", 506.0),
                lambda r: r["flag_writes"][0].__setitem__(
                    "value", True)):
            bad = copy.deepcopy(rec)
            mutate(bad)
            with self.assertRaises(ValueError):
                ins._validate_records(bad)

    def test_mixed_key_mappings(self):
        for bad in ({1: "a", "b": 2},
                    {"exhibits": {1: "x", "ch_head": {}}},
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
                         ("63b1b60", "41 57", "push", "%r15"))
        self.assertEqual(ins.addr_of(GOOD), CHAIN)
        self.assertEqual(ins.mnemonic_of(GOOD), "push")
        for bad in ("063b1b60:\t41 57\tpush   %r15",
                    "63b1b60: 41 57 push   %r15",
                    "63B1B60:\t41 57\tpush   %r15",
                    "63b1b60:\t41 57\tpush   %r15\n",
                    123, None):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    ins.parse_line(bad)
        lines, _strict = ins.objdump_lines(0x63B1D10, 0x63B1D36)
        with self.assertRaises(ValueError):
            ins._strict_tuples(lines[:-1] + [lines[0]])  # reorder
        with self.assertRaises(ValueError):
            ins._strict_tuples(lines[1:3] + lines[4:])  # gap
        with self.assertRaises(ValueError):
            ins._strict_tuples(lines + [lines[-1]])  # duplicate
        with self.assertRaises(ValueError):
            ins._strict_tuples([GOOD, " 63b1b63:\t00 00 "])

    def test_objdump_range_identity(self):
        for args in ((True, 0x63B1D36), (0x63B1D10, "x"),
                     (0x63B1D36, 0x63B1D10), (CHAIN, 0x63B1D5A),
                     (CHAIN, 0x63B1B91)):
            with self.subTest(args=args):
                with self.assertRaises((TypeError, ValueError)):
                    ins.objdump_lines(*args)

    def test_scan_targets_identity(self):
        text_addr = 0x63B0000
        data = bytearray(0x100)
        i = 0x40
        rel = CHAIN - (text_addr + i + 5)
        data[i] = 0xE8
        data[i + 1:i + 5] = struct.pack("<i", rel)
        data[-2] = 0xE8  # truncated tail candidate: no struct.error
        self.assertEqual(
            ins.scan_targets(bytes(data), text_addr, 0xE8, CHAIN),
            [text_addr + i])
        self.assertEqual(
            ins.scan_targets(bytearray(data), text_addr, 0xE9, CHAIN),
            [])
        lea = bytearray(0x100)
        j = 0x20
        lea[j:j + 3] = bytes([0x49, 0x8D, 0x05])
        lea[j + 3:j + 7] = struct.pack(
            "<i", CHAIN - (text_addr + j + 7))
        lea[-3:] = bytes([0x4D, 0x8D, 0x3D])
        self.assertEqual(ins._scan_lea(bytes(lea), text_addr, CHAIN),
                         [text_addr + j])
        for bad_data, bad_op in ((bytes(data), True),
                                 (bytes(data), 0x90),
                                 ("e8", 0xE8), (123, 0xE8)):
            with self.assertRaises(ValueError):
                ins.scan_targets(bad_data, text_addr, bad_op, CHAIN)
        with self.assertRaises(ValueError):
            ins.scan_targets(bytes(data), True, 0xE8, CHAIN)
        with self.assertRaises(ValueError):
            ins.scan_targets(bytes(data), text_addr, 0xE8, "chain")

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
            [(CHAIN, CHAIN + 506)])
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
        for args in ((True, 1), (CHAIN, True), (CHAIN, 0),
                     (CHAIN, -1), ("0x63b1b60", 1)):
            with self.assertRaises((TypeError, ValueError)):
                ins.read_va(*args)
            with self.assertRaises((TypeError, ValueError)):
                ins.read(*args)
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
        # ch_join tiles exactly; dropping/reordering a line or
        # truncating the hex claim is refused.
        lines, strict = ins.objdump_lines(0x63B1C28, 0x63B1C5B)
        self.assertEqual(strict, 10)
        claimed = ins._hex_bytes(
            (PACKET / "ch_join.hex").read_bytes(), "ch_join.hex")
        rows = ins._exhibit_tuples(lines, 0x63B1C28, 0x63B1C5B,
                                   claimed)
        self.assertEqual(len(rows), 10)
        self.assertEqual(rows[4][2], "call")
        # The 8-byte mov shows a truncated seven-byte column; the
        # reader expands it against the hex exhibit, exactly.
        self.assertEqual(rows[0][1], "49 8b b4 24 10 e4 00 00")
        with self.assertRaises(ValueError):
            ins._exhibit_tuples(lines[:-1], 0x63B1C28, 0x63B1C5B,
                                claimed)
        with self.assertRaises(ValueError):
            ins._exhibit_tuples(lines[1:] + lines[:1], 0x63B1C28,
                                0x63B1C5B, claimed)
        with self.assertRaises(ValueError):
            ins._exhibit_tuples(lines, 0x63B1C28, 0x63B1C5B,
                                claimed[:-1])

    def test_key_tables_controls(self):
        self.assertEqual(len(ins.KEY_BYTES), 24)
        self.assertEqual(len(ins.KEY_CALLS), 14)
        self.assertEqual(len(ins.RIP_TARGETS), 0)
        self.assertEqual(len(ins.LEAS), 0)
        self.assertEqual(len(ins.FDES), 1)
        self.assertIn((0x63B1B64, "4c8d7170"), ins.KEY_BYTES)
        self.assertEqual(
            sum(stop - start for _n, start, stop, _s in ins.EXCERPTS),
            227)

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
        self.assertEqual(rec["chain_fde"]["size_bytes"], 506)
        self.assertEqual(rec["census"]["chain_e9"], [])
        with self.assertRaises(ValueError):
            ins._parse_json(b'{"a":1,"a":1}', "records", exact=True)
        self.assertEqual(
            json.loads(json.dumps(rec))["census"]["chain_e8_count"],
            3)


if __name__ == "__main__":
    unittest.main()
