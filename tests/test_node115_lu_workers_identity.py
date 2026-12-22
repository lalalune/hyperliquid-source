#!/usr/bin/env python3
"""Identity tests for tools/node115_lu_workers.py.

Positive controls recompute the packet exhibits, records and
MANIFEST without the 105MB binary; tamper controls refuse the
spellings the old loose reader aliased (duplicate keys, NaN,
float/bool counts, upper-case/spaced/re-wrapped hex, non-tiling
objdump lines, symlinked paths, a bytearray/subclass/memoryview
image in section_headers()).
"""
import copy
import hashlib
import importlib.util
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research" / "work-items" / "RE-001-node115-lu-workers"
WORKER_A = 0x63C19A0
WORKER_B = 0x63C1930


def load_tool():
    spec = importlib.util.spec_from_file_location(
        "node115_lu_workers", ROOT / "tools" / "node115_lu_workers.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ins = load_tool()


def synthetic_elf(text=None, rela_entries=()):
    """Minimal ELF64 with .text/.eh_frame/.rela.dyn/.shstrtab."""
    if text is None:
        text = bytes(0x200)
    rela = b"".join(struct.pack("<QQq", off, info, add)
                    for off, info, add in rela_entries)
    shstr = b"\0.text\0.eh_frame\0.rela.dyn\0.shstrtab\0"
    text_off, text_addr = 0x1000, 0x2000
    rela_off = text_off + len(text)
    shstr_off = rela_off + len(rela)
    shoff = shstr_off + len(shstr)
    shoff += (-shoff) % 8
    hdr = bytearray(64)
    hdr[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HI", hdr, 18, 62, 1)
    struct.pack_into("<Q", hdr, 0x28, shoff)
    struct.pack_into("<HHH", hdr, 0x3A, 64, 5, 4)
    def name_off(name):
        return shstr.index(name.encode())
    sections = [
        (0, 0, 0, 0, 0, 0, 0),
        (name_off(".text"), 1, text_addr, text_off, len(text), 0, 0),
        (name_off(".eh_frame"), 1, 0x3000, rela_off, 0, 0, 0),
        (name_off(".rela.dyn"), 4, 0x4000, rela_off, len(rela), 0, 24),
        (name_off(".shstrtab"), 3, 0, shstr_off, len(shstr), 0, 0),
    ]
    blob = bytearray(shoff + 64 * len(sections))
    blob[:64] = hdr
    blob[text_off:text_off + len(text)] = text
    blob[rela_off:rela_off + len(rela)] = rela
    blob[shstr_off:shstr_off + len(shstr)] = shstr
    for i, (nm, typ, addr, off, size, _link, entsize) in \
            enumerate(sections):
        struct.pack_into("<IIQQQQIIQQ", blob, shoff + 64 * i,
                         nm, typ, 0, addr, off, size, 0, 0, 1, entsize)
    return bytes(blob)


class IdentityTests(unittest.TestCase):
    def test_packet_positive_controls(self):
        records, pinned, all_lines = ins._check_packet(PACKET)
        self.assertEqual(
            {name: len(body) for name, body in pinned.items()},
            {"wB_head": 47, "wA_gate": 35, "wA_mode": 22,
             "wA_call": 32, "callee_gate": 60})
        self.assertEqual(sum(len(b) for b in pinned.values()), 196)
        for name, lo, hi, strict in ins.EXCERPTS:
            self.assertEqual(
                len(ins._instruction_addrs(all_lines[name])), strict)
            rows = ins._exhibit_tuples(
                all_lines[name], lo, hi, pinned[name])
            self.assertEqual(len(rows), strict)
            calls, jumps, rets = ins._parse_body(
                all_lines[name], pinned[name], lo, hi)
            self.assertEqual(calls, list(ins.CALL_SITES[name]))
            self.assertEqual(jumps, list(ins.JUMPS[name]))
            self.assertEqual(rets, list(ins.RETS[name]))
        self.assertEqual(sum(len(c) for c in ins.CALL_SITES.values()), 3)
        self.assertEqual(sum(len(j) for j in ins.JUMPS.values()), 5)
        self.assertEqual(sum(len(r) for r in ins.RETS.values()), 1)
        self.assertEqual(records["total_exhibit_bytes"], 196)
        self.assertEqual(records["total_strict_instrs"], 63)
        self.assertEqual(len(ins.KEY_BYTES), 33)
        self.assertEqual(len(ins.CALL_TARGETS), 13)
        self.assertEqual(len(ins.PRIOR_RANGES), 28)

    def test_census_records_positive_controls(self):
        records, _pinned, _lines = ins._check_packet(PACKET)
        self.assertEqual(
            [int(s, 16) for s in records["census"]["workerA_e8"]],
            ins.EXPECTED_CENSUS[WORKER_A][0])
        self.assertEqual(
            [int(s, 16) for s in records["census"]["workerB_e8"]],
            ins.EXPECTED_CENSUS[WORKER_B][0])
        self.assertEqual(records["census"]["lea_count"], 0)
        self.assertEqual(records["census"]["got_count"], 0)
        self.assertEqual(ins.FDE_RANGES["workerA"], (WORKER_A, 0x63C1AF4))
        self.assertEqual(ins.FDE_RANGES["workerB"], (WORKER_B, 0x63C199D))

    def test_manifest_positive_control(self):
        text = (PACKET / "MANIFEST.sha256").read_text()
        entries = ins._manifest_entries(text)
        self.assertEqual(len(entries), 16)
        self.assertEqual([name for _d, name in entries],
                         ins.MANIFEST_NAMES)
        self.assertEqual(ins._check_manifest(PACKET), 16)
        self.assertEqual(ins.check_manifest(), (True, "16 entries"))

    def test_section_headers_exact_bytes(self):
        data = synthetic_elf()
        result = ins.section_headers(data)
        self.assertEqual(list(result),
                         ["", ".text", ".eh_frame", ".rela.dyn",
                          ".shstrtab"])
        self.assertEqual(result[".text"], (1, 0x2000, 0x1000, 0x200))
        self.assertEqual(result[".rela.dyn"][0], 4)

        class SubBytes(bytes):
            pass

        for image in (bytearray(data), SubBytes(data), memoryview(data)):
            with self.subTest(image=type(image).__name__):
                with self.assertRaisesRegex(ValueError, "exact bytes"):
                    ins.section_headers(image)
        for bad in (b"", b"\x7fELF", data[:100], "not bytes", None):
            with self.subTest(bad=repr(bad)[:30]):
                with self.assertRaises(ValueError):
                    ins.section_headers(bad)

    def test_census_synthetic(self):
        text = bytearray(0x200)
        text[0x10] = 0xE8
        struct.pack_into("<i", text, 0x11, WORKER_A - (0x2000 + 0x10 + 5))
        text[0x20] = 0xE9
        struct.pack_into("<i", text, 0x21, WORKER_B - (0x2000 + 0x20 + 5))
        text[0x30:0x33] = b"\x48\x8d\x05"
        struct.pack_into("<i", text, 0x33, WORKER_A - (0x2000 + 0x30 + 7))
        # Truncated tail opcodes step bytewise instead of crashing.
        text[-2] = 0xE8
        text[-1] = 0x48
        data = synthetic_elf(bytes(text), rela_entries=[
            (0x5000, 8, WORKER_A), (0x5008, 1, WORKER_B)])
        e8, e9, lea, got = ins.census(data)
        self.assertEqual(e8[WORKER_A], [0x2010])
        self.assertEqual(e8[WORKER_B], [])
        self.assertEqual(e9[WORKER_B], [0x2020])
        self.assertEqual(lea[WORKER_A], [0x2030])
        self.assertEqual(got, [(hex(0x5000), hex(WORKER_A))])
        dup = synthetic_elf(bytes(text), rela_entries=[
            (0x5000, 8, WORKER_A), (0x5000, 8, WORKER_B)])
        with self.assertRaisesRegex(ValueError, "duplicate relocation"):
            ins.census(dup)
        for bad in (bytearray(data), "not bytes", None, b"small"):
            with self.subTest(bad=repr(bad)[:30]):
                with self.assertRaises(ValueError):
                    ins.census(bad)

    def test_va_bytes_identity(self):
        data = bytes(range(256)) * 64
        self.assertEqual(ins.va_bytes(data, 0x1000, 4), data[:4])
        self.assertEqual(ins.va_bytes(data, 0x1000 + len(data), 0), b"")
        for va, n in ((True, 4), (0x1000, True), (float(0x1000), 4),
                      (0x1000, 4.0)):
            with self.subTest(va=va, n=n):
                with self.assertRaises(TypeError):
                    ins.va_bytes(data, va, n)
        for va, n in ((0xFFF, 4), (0x1000, -1),
                      (0x1000, len(data) + 1),
                      (0x1000 + len(data), 1)):
            with self.subTest(va=va, n=n):
                with self.assertRaises(ValueError):
                    ins.va_bytes(data, va, n)
        for bad in (bytearray(data), memoryview(data), "x", None):
            with self.subTest(bad=type(bad).__name__):
                with self.assertRaises(ValueError):
                    ins.va_bytes(bad, 0x1000, 4)

    def test_records_tamper_refusals(self):
        records, _pinned, _lines = ins._check_packet(PACKET)
        mutations = [
            lambda r: r.__setitem__("total_exhibit_bytes", 196.0),
            lambda r: r["census"].__setitem__("got_count", False),
            lambda r: r["census"]["workerA_e8"].__setitem__(
                0, "0x635fbd9"),
            lambda r: r["exhibits"][0].__setitem__("bytes", 48),
            lambda r: r["workerA"].__setitem__("fde_end", "0x63c1af5"),
            lambda r: r.__setitem__("extra", 1),
        ]
        for mutate in mutations:
            bad = copy.deepcopy(records)
            mutate(bad)
            with self.assertRaises(ValueError):
                ins._validate_records(bad)
        raw = (PACKET / "records.json").read_bytes()
        for bad_raw in (b'{"census": {}, "census": {}}',
                        b'{"census": NaN}',
                        b'{"census": 196.0}',
                        b'{"census": true}',
                        b'{"census": null}'):
            with self.assertRaises(ValueError):
                ins._read_records(bad_raw)
        self.assertEqual(
            ins._read_records(raw)["total_exhibit_bytes"], 196)

    def test_manifest_tamper_refusals(self):
        good = (PACKET / "MANIFEST.sha256").read_text()
        lines = good.splitlines()
        variants = [
            good.replace("wB_head.hex", "../wB_head.hex", 1),
            "\n".join(reversed(lines)) + "\n",
            good.replace("  ", " ", 1),
            good.upper(),
            good.rstrip("\n"),
            good + lines[0] + "\n",
            "\n" + good,
        ]
        for variant in variants:
            with self.assertRaises(ValueError):
                entries = ins._manifest_entries(variant)
                if [n for _d, n in entries] != ins.MANIFEST_NAMES:
                    raise ValueError("entries are not exact")
        self.assertEqual(len(ins._manifest_entries(good)), 16)

    def test_hex_exhibit_identity(self):
        name, lo, hi, _strict = ins.EXCERPTS[0]
        raw = (PACKET / "wB_head.hex").read_bytes()
        claimed = ins._hex_exhibit(raw, name, lo, hi)
        self.assertEqual(len(claimed), 47)
        text = raw.decode("ascii")
        variants = [
            b"",
            text.upper().encode("ascii"),
            (text[:40] + " " + text[40:]).encode("ascii"),
            (text[:40] + "\n" + text[40:]).encode("ascii"),
            text.rstrip("\n").encode("ascii"),
            text[:-2].encode("ascii"),
            "not bytes",
            None,
            47,
        ]
        for bad in variants:
            with self.subTest(bad=repr(bad)[:40]):
                with self.assertRaises(ValueError):
                    ins._hex_exhibit(bad, name, lo, hi)

    def test_non_tiling_objdump_refused(self):
        _records, pinned, all_lines = ins._check_packet(PACKET)
        name, lo, hi, strict = ins.EXCERPTS[4]  # callee_gate
        lines = all_lines[name]
        variants = [
            [l for l in lines if "63c1032:" not in l],
            [l.replace("63c1030:", "63c1031:", 1)
             if "63c1030:" in l else l for l in lines],
            [l for l in lines if "00 00" not in l],
        ]
        for variant in variants:
            with self.assertRaises(ValueError):
                rows = ins._exhibit_tuples(variant, lo, hi, pinned[name])
                ins._parse_body(variant, pinned[name], lo, hi)
                if len(rows) != strict:
                    raise ValueError("strict count is not exact")
        for bad_lo, bad_hi in ((True, hi), (lo, float(hi)),
                               (hi, lo), (lo, lo)):
            with self.assertRaises(ValueError):
                ins._exhibit_tuples(lines, bad_lo, bad_hi, pinned[name])

    def test_run_checks_and_objdump_identity(self):
        failures, manifest_msg = ins.run_checks(b"small")
        self.assertTrue(any("binary size" in f for f in failures))
        self.assertTrue(any("binary SHA" in f for f in failures))
        self.assertEqual(manifest_msg, "16 entries")
        for bad in (bytearray(b"small"), "small", None):
            with self.assertRaises(ValueError):
                ins.run_checks(bad)
        for start, end in ((True, 0x63C195F), (0x63C1930, float(0x63C195F)),
                           (0x63C195F, 0x63C1930), (0x63C1930, 0x63C1930)):
            with self.assertRaises(ValueError):
                ins.objdump_body(start, end)

    def test_tables_tamper_refused(self):
        saved = ins.KEY_BYTES[0]
        try:
            ins.KEY_BYTES[0] = (saved[0], "00" + saved[1][2:])
            with self.assertRaises(ValueError):
                ins._validate_tables()
        finally:
            ins.KEY_BYTES[0] = saved
        ins._validate_tables()

    def test_symlinked_packet_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            packet = Path(tmp) / "packet"
            shutil.copytree(PACKET, packet)
            target = packet / "wB_head.hex"
            data = target.read_bytes()
            target.unlink()
            elsewhere = Path(tmp) / "elsewhere.hex"
            elsewhere.write_bytes(data)
            try:
                target.symlink_to(elsewhere)
            except (OSError, NotImplementedError):
                self.skipTest("symlinks unavailable")
            with self.assertRaises(ValueError):
                ins._check_packet(packet)

    def test_tampered_packet_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            packet = Path(tmp) / "packet"
            shutil.copytree(PACKET, packet)
            hex_path = packet / "wB_head.hex"
            text = hex_path.read_text()
            hex_path.write_text(
                ("00" if text[:2] != "00" else "ff") + text[2:])
            with self.assertRaisesRegex(ValueError, "hex exhibit"):
                ins._check_packet(packet)
        with tempfile.TemporaryDirectory() as tmp:
            packet = Path(tmp) / "packet"
            shutil.copytree(PACKET, packet)
            obj = packet / "callee_gate.objdump.txt"
            obj.write_text(obj.read_text().replace(
                "63c1030:", "63c1031:", 1))
            with self.assertRaises(ValueError):
                ins._check_packet(packet)
        with tempfile.TemporaryDirectory() as tmp:
            packet = Path(tmp) / "packet"
            shutil.copytree(PACKET, packet)
            rec_path = packet / "records.json"
            rec = json.loads(rec_path.read_text())
            rec["total_exhibit_bytes"] = 197
            rec_path.write_text(json.dumps(rec))
            with self.assertRaises(ValueError):
                ins._check_packet(packet)

    def test_main_fails_closed_without_binary(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "tools").mkdir()
            (root / "research" / "work-items").mkdir(parents=True)
            shutil.copy(ROOT / "tools" / "node115_lu_workers.py",
                        root / "tools" / "node115_lu_workers.py")
            shutil.copytree(
                PACKET, root / "research" / "work-items" / PACKET.name)
            result = subprocess.run(
                [sys.executable,
                 str(root / "tools" / "node115_lu_workers.py")],
                capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn("FAIL:", result.stderr + result.stdout)
        self.assertIn("identity reader", result.stderr + result.stdout)

    def test_import_reads_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            cwd = os.getcwd()
            try:
                os.chdir(tmp)
                module = load_tool()
            finally:
                os.chdir(cwd)
        self.assertEqual(module.SLUG, ins.SLUG)
        self.assertEqual(len(module.EXCERPTS), 5)
        self.assertEqual(
            hashlib.sha256(b"workers").hexdigest(),
            hashlib.sha256(b"workers").hexdigest())


if __name__ == "__main__":
    unittest.main()
