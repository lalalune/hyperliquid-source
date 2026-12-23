#!/usr/bin/env python3
"""Identity tests for tools/node115_lu_timed_wait.py.

Positive controls recompute the packet exhibit/records/MANIFEST
without the 105MB binary; tamper controls refuse the spellings the
old loose reader aliased (duplicate keys, NaN, float/bool counts,
upper-case/spaced/re-wrapped hex, non-tiling objdump lines,
symlinked paths, lone-surrogate fail() messages).
"""
import ast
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
PACKET = ROOT / "research" / "work-items" / \
    "RE-001-node115-lu-timed-wait"
GOOD = " 5bb2440:\t55                   \tpush   rbp"


def load_tool():
    spec = importlib.util.spec_from_file_location(
        "node115_lu_timed_wait",
        ROOT / "tools" / "node115_lu_timed_wait.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ins = load_tool()


class IdentityTests(unittest.TestCase):
    def test_packet_positive_controls(self):
        records, claimed, lines = ins._check_packet(PACKET)
        self.assertEqual(records["target"]["node"], 115)
        self.assertEqual(records["bodies"]["timed_wait"]["bytes"], 4525)
        self.assertEqual(len(claimed), 4525)
        self.assertEqual(hashlib.sha256(claimed).hexdigest(),
                         ins.BODY_SHA)
        self.assertEqual(len(ins._instruction_addrs(lines)), 1090)
        rows = ins._exhibit_tuples(lines, ins.BODY_LO, ins.BODY_HI,
                                   claimed)
        self.assertEqual(len(rows), 1090)
        calls, jumps, rets = ins._parse_body(
            lines, claimed, ins.BODY_LO, ins.BODY_HI)
        self.assertEqual(calls, list(ins.CALL_SITES))
        self.assertEqual(len(calls), 57)
        self.assertEqual(jumps, list(ins.JUMPS))
        self.assertEqual(len(jumps), 206)
        self.assertTrue(all(ins.BODY_LO <= t < ins.BODY_HI
                            for _s, t in jumps))
        self.assertEqual(rets, [0x5BB3486])
        self.assertEqual(claimed[0x1046], 0xC3)
        self.assertEqual(claimed[0x1045], 0x5D)

    def test_manifest_positive_control(self):
        text = (PACKET / "MANIFEST.sha256").read_text()
        entries = ins._manifest_entries(text)
        self.assertEqual(len(entries), 8)
        self.assertEqual([name for _d, name in entries],
                         ins.MANIFEST_NAMES)
        self.assertEqual(ins._check_manifest(PACKET), 8)

    def test_body_census_positive_control(self):
        _records, claimed, _lines = ins._check_packet(PACKET)
        got, e8 = ins._body_census(claimed)
        self.assertEqual(got, ins.GOT_SCAN)
        self.assertEqual(e8, ins.E8_SCAN)
        self.assertEqual(got[ins.GOT_CLEANUP], 10)
        self.assertEqual(got[ins.GOT_DEADLINE_ADD], 1)
        self.assertEqual(sum(got.values()), 40)
        with self.assertRaises(ValueError):
            ins._body_census(claimed[:-1])
        with self.assertRaises(ValueError):
            ins._body_census("not bytes")

    def test_records_tamper_refusals(self):
        records, _claimed, _lines = ins._check_packet(PACKET)
        mutations = [
            lambda r: r["bodies"]["timed_wait"].__setitem__(
                "bytes", 4525.0),
            lambda r: r["census"].__setitem__("callers_e8", True),
            lambda r: r["census"].__setitem__(
                "callers_got_0x64e0ff0", 41),
            lambda r: r["got_resolutions"].__setitem__(
                "0x64e0ff0", "0x5bb2441"),
            lambda r: r["futex_sites"].__setitem__("nr", 203),
            lambda r: r.__setitem__("extra", 1),
            lambda r: r["xorshift"]["shifts"].__setitem__(0, 14),
        ]
        for mutate in mutations:
            bad = copy.deepcopy(records)
            mutate(bad)
            with self.assertRaises(ValueError):
                ins._validate_records(bad)
        raw = (PACKET / "records.json").read_bytes()
        for bad_raw in (b'{"target": {}, "target": {}}',
                        b'{"target": NaN}',
                        b'{"target": 115.0}'):
            with self.assertRaises(ValueError):
                ins._read_records(bad_raw)
        self.assertEqual(ins._read_records(raw)["target"]["node"], 115)

    def test_manifest_tamper_refusals(self):
        good = (PACKET / "MANIFEST.sha256").read_text()
        lines = good.splitlines()
        variants = [
            good.replace("fde2440.hex", "../fde2440.hex", 1),
            "\n".join(reversed(lines)) + "\n",
            good.replace("  ", " ", 1),
            good.upper(),
            good.rstrip("\n"),
            good + lines[0] + "\n",
        ]
        for variant in variants:
            with self.assertRaises(ValueError):
                entries = ins._manifest_entries(variant)
                if [n for _d, n in entries] != ins.MANIFEST_NAMES:
                    raise ValueError("entries are not exact")
        self.assertEqual(len(ins._manifest_entries(good)), 8)

    def test_hex_exhibit_identity(self):
        raw = (PACKET / "fde2440.hex").read_bytes()
        claimed = ins._hex_exhibit(raw)
        self.assertEqual(len(claimed), 4525)
        self.assertEqual(claimed[:10],
                         bytes.fromhex("55415741564155415453"))
        text = raw.decode("ascii")
        variants = [
            b"",
            text.upper().encode("ascii"),
            (text[:100] + " " + text[100:]).encode("ascii"),
            (text[:100] + "\n" + text[100:]).encode("ascii"),
            text.rstrip("\n").encode("ascii"),
            text[:-2].encode("ascii"),
            "not bytes",
            None,
            4525,
        ]
        for bad in variants:
            with self.subTest(bad=repr(bad)[:40]):
                with self.assertRaises(ValueError):
                    ins._hex_exhibit(bad)

    def test_objdump_line_identity(self):
        parsed = ins._parse_line(GOOD)
        self.assertEqual(parsed[0], "5bb2440")
        self.assertEqual(parsed[2], "push")
        for bad in ("5bb2440: 55 push",
                    "05bb2440:\t55\tpush   rbp",
                    "5bb2440:\t55\tPUSH   rbp",
                    "5bb2440:\t5g\tpush   rbp",
                    "5bb2440:\t55\t"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    ins._parse_line(bad)

    def test_non_tiling_objdump_refused(self):
        _records, claimed, lines = ins._check_packet(PACKET)
        variants = []
        variants.append([l for l in lines if "5bb2441:" not in l])
        variants.append([
            l.replace("5bb2440:", "5bb2441:", 1)
            if "5bb2440:" in l else l for l in lines])
        # Direct-call operand target disagreeing with its rel32.
        variants.append([
            l.replace("5c842e0", "5c842e1", 1)
            if "call" in l and "5c842e0" in l else l for l in lines])
        for variant in variants:
            with self.assertRaises(ValueError):
                rows = ins._exhibit_tuples(
                    variant, ins.BODY_LO, ins.BODY_HI, claimed)
                ins._parse_body(variant, claimed,
                                ins.BODY_LO, ins.BODY_HI)
                if len(rows) != 1090:
                    raise ValueError("strict count is not exact")
        for lo, hi in ((True, ins.BODY_HI),
                       (ins.BODY_LO, float(ins.BODY_HI)),
                       (ins.BODY_HI, ins.BODY_LO),
                       (ins.BODY_LO, ins.BODY_LO)):
            with self.assertRaises(ValueError):
                ins._exhibit_tuples(lines, lo, hi, claimed)

    def test_e8_census_synthetic(self):
        text = bytearray(0x200)
        target = ins.BODY_LO
        rel = target - (ins.TEXT_VA + 0x100 + 5)
        text[0x100] = 0xE8
        struct.pack_into("<i", text, 0x101, rel)
        text[0x110] = 0xE9
        struct.pack_into("<i", text, 0x111,
                         target - (ins.TEXT_VA + 0x110 + 5))
        hits = ins._e8_census(bytes(text), ins.TEXT_VA,
                              [target, ins.BODY_HI])
        self.assertEqual(hits, {target: 1, ins.BODY_HI: 0})
        with self.assertRaises(ValueError):
            ins._e8_census(bytes(text), ins.TEXT_VA, [target, target])
        with self.assertRaises(ValueError):
            ins._e8_census(bytes(text), True, [target])

    def test_fail_exact_str_message(self):
        for message in (123, None, b"x", ["x"],
                        "\ud800", "bad \udfff message"):
            with self.subTest(message=repr(message)):
                with self.assertRaisesRegex(
                        ValueError, "exact str message"):
                    ins.fail(message)
        with self.assertRaises(SystemExit):
            ins.fail("checked fact")

    def test_site_exact_int_va(self):
        tree = ast.parse(
            (ROOT / "tools" / "node115_lu_timed_wait.py")
            .read_text(encoding="utf-8"))
        site = None
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef) and node.name == "site":
                site = node
        self.assertIsNotNone(site)
        module = ast.Module(body=[site], type_ignores=[])
        namespace = {"BODY_LO": ins.BODY_LO}
        exec(compile(module, "site", "exec"), namespace)
        func = namespace["site"]
        self.assertEqual(func(ins.BODY_LO), 0)
        self.assertEqual(func(ins.BODY_LO + 0x16), 0x16)
        for va in (True, float(ins.BODY_LO), "va", None):
            with self.assertRaises(TypeError):
                func(va)
        for va in (0, ins.BODY_LO - 1, -1):
            with self.assertRaises(ValueError):
                func(va)

    def test_tables_tamper_refused(self):
        saved = ins.GOT_SCAN[ins.GOT_CLEANUP]
        try:
            ins.GOT_SCAN[ins.GOT_CLEANUP] = saved + 1
            with self.assertRaises(ValueError):
                ins._validate_tables()
        finally:
            ins.GOT_SCAN[ins.GOT_CLEANUP] = saved
        ins._validate_tables()

    def test_symlinked_packet_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            packet = Path(tmp) / "packet"
            shutil.copytree(PACKET, packet)
            target = packet / "fde2440.hex"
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
            hex_path = packet / "fde2440.hex"
            text = hex_path.read_text()
            hex_path.write_text(
                ("00" if text[:2] != "00" else "ff") + text[2:])
            with self.assertRaises(ValueError):
                ins._check_packet(packet)
        with tempfile.TemporaryDirectory() as tmp:
            packet = Path(tmp) / "packet"
            shutil.copytree(PACKET, packet)
            obj = packet / "fde2440.objdump.txt"
            obj.write_text(obj.read_text().replace(
                "5bb2440:", "5bb2441:", 1))
            with self.assertRaises(ValueError):
                ins._check_packet(packet)
        with tempfile.TemporaryDirectory() as tmp:
            packet = Path(tmp) / "packet"
            shutil.copytree(PACKET, packet)
            rec_path = packet / "records.json"
            rec = json.loads(rec_path.read_text())
            rec["census"]["callers_got_0x64e0ff0"] = 41
            rec_path.write_text(json.dumps(rec))
            with self.assertRaises(ValueError):
                ins._check_packet(packet)

    def test_main_fails_closed_without_binary(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "tools").mkdir()
            (root / "research" / "work-items").mkdir(parents=True)
            shutil.copy(ROOT / "tools" / "node115_lu_timed_wait.py",
                        root / "tools" / "node115_lu_timed_wait.py")
            shutil.copytree(
                PACKET,
                root / "research" / "work-items" / PACKET.name)
            result = subprocess.run(
                [sys.executable,
                 str(root / "tools" / "node115_lu_timed_wait.py")],
                capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn("FAIL:", result.stdout)
        self.assertIn("identity reader", result.stdout)

    def test_import_reads_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            cwd = os.getcwd()
            try:
                os.chdir(tmp)
                module = load_tool()
            finally:
                os.chdir(cwd)
        self.assertEqual(module.SLUG, ins.SLUG)
        self.assertEqual(module.BODY_HI - module.BODY_LO, 4525)


if __name__ == "__main__":
    unittest.main()
