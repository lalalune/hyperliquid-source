#!/usr/bin/env python3
"""Identity tests for tools/node115_lu_entry_word.py.

Positive controls recompute the packet exhibit, records and
MANIFEST without the 105MB binary; tamper controls refuse the
spellings the old loose reader aliased (duplicate keys, NaN,
float/bool counts, upper-case/spaced/re-wrapped hex, non-tiling
objdump lines, symlinked paths, lone-surrogate fail() messages).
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
    "RE-001-node115-lu-entry-word"
GOOD = " 5bb6790:\t55                   \tpush   rbp"


def load_tool():
    spec = importlib.util.spec_from_file_location(
        "node115_lu_entry_word",
        ROOT / "tools" / "node115_lu_entry_word.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ins = load_tool()


class IdentityTests(unittest.TestCase):
    def test_packet_positive_controls(self):
        records, bodies, all_lines = ins._check_packet(PACKET)
        self.assertEqual(
            {name: len(body) for name, body in bodies.items()},
            {"helper": 329})
        for name, (lo, hi, sha) in ins.BODIES.items():
            self.assertEqual(
                hashlib.sha256(bodies[name]).hexdigest(), sha)
            strict, cont, ret = ins.EXHIBITS[name]
            self.assertEqual((strict, cont), (99, 5))
            self.assertEqual(
                records["bodies"]["helper"]["instructions"],
                strict + cont)
            self.assertEqual(
                len(ins._instruction_addrs(all_lines[name])), strict)
            rows = ins._exhibit_tuples(
                all_lines[name], lo, hi, bodies[name])
            self.assertEqual(len(rows), strict)
            calls, jumps, rets = ins._parse_body(
                all_lines[name], bodies[name], lo, hi)
            self.assertEqual(calls, list(ins.CALL_SITES[name]))
            self.assertEqual(jumps, list(ins.JUMPS[name]))
            self.assertEqual(rets, [ret])
        self.assertEqual(
            sum(len(c) for c in ins.CALL_SITES.values()), 2)
        self.assertEqual(
            sum(len(j) for j in ins.JUMPS.values()), 16)
        # Every exhibited jump stays inside its exhibit.
        outside = [(name, site, target)
                   for name, rows in ins.JUMPS.items()
                   for site, target in rows
                   if not ins.BODIES[name][0] <= target
                   < ins.BODIES[name][1]]
        self.assertEqual(outside, [])
        # The thirteen word-transition needles sit on the pinned
        # bytes at their recorded sites.
        helper = bodies["helper"]
        for va, needle, _name in ins.NEEDLES:
            self.assertEqual(
                helper[va - ins.HELPER_LO:
                       va - ins.HELPER_LO + len(needle)], needle)

    def test_census_and_got_positive_controls(self):
        records, bodies, lines = ins._check_packet(PACKET)
        self.assertEqual(len(ins.CENSUS_E8), 2)
        self.assertEqual(len(ins.CENSUS_PARK), 3)
        self.assertEqual(len(ins.CENSUS_HELPER_SITES), 13)
        self.assertEqual(ins.CENSUS_CLEANUP, 44)
        self.assertEqual(
            records["census"]["got_cleanup_call_sites"], 44)
        slots = ins._got_slots(lines, bodies)
        self.assertEqual(slots, set(ins.GOT_EXTERNAL))
        self.assertEqual(ins.GOT_EXPECTED[ins.GOT_HELPER],
                         ins.HELPER_LO)

    def test_manifest_positive_control(self):
        text = (PACKET / "MANIFEST.sha256").read_text()
        entries = ins._manifest_entries(text)
        self.assertEqual(len(entries), 8)
        self.assertEqual([name for _d, name in entries],
                         ins.MANIFEST_NAMES)
        self.assertEqual(ins._check_manifest(PACKET), 8)

    def test_census_synthetic(self):
        text = bytearray(0x200)
        # Direct E8 call to lookup at +0x80; E9 must not count.
        rel = ins.LOOKUP - (ins.TEXT_VA + 0x80 + 5)
        text[0x80] = 0xE8
        struct.pack_into("<i", text, 0x81, rel)
        text[0x90] = 0xE9
        struct.pack_into("<i", text, 0x91, rel - 0x10)
        # Indirect ff15 calls through each census slot; an ff25
        # spelling must not count.
        for off, slot in ((0x100, ins.GOT_PARK),
                          (0x110, ins.GOT_HELPER),
                          (0x120, ins.GOT_CLEANUP)):
            text[off:off + 2] = b"\xff\x15"
            struct.pack_into(
                "<i", text, off + 2, slot - (ins.TEXT_VA + off + 6))
        text[0x130:0x132] = b"\xff\x25"
        struct.pack_into(
            "<i", text, 0x132,
            ins.GOT_PARK - (ins.TEXT_VA + 0x130 + 6))
        e8, park, helper, cleanup = ins._census(
            bytes(text), ins.TEXT_VA)
        self.assertEqual(e8, [ins.TEXT_VA + 0x80])
        self.assertEqual(park, [ins.TEXT_VA + 0x100])
        self.assertEqual(helper, [ins.TEXT_VA + 0x110])
        self.assertEqual(cleanup, 1)
        with self.assertRaises(ValueError):
            ins._census(bytes(text), True)
        with self.assertRaises(ValueError):
            ins._census("not bytes", ins.TEXT_VA)

    def test_records_tamper_refusals(self):
        records, _bodies, _lines = ins._check_packet(PACKET)
        mutations = [
            lambda r: r["bodies"]["helper"].__setitem__(
                "bytes", 329.0),
            lambda r: r["census"].__setitem__(
                "got_cleanup_call_sites", True),
            lambda r: r["census"].__setitem__(
                "got_cleanup_call_sites", 45),
            lambda r: r["census"]["e8_lookup"].__setitem__(
                0, "0x5bb3e62"),
            lambda r: r["got"].__setitem__(
                "0x64ec160", "0x5bb6791"),
            lambda r: r.__setitem__("extra", 1),
        ]
        for mutate in mutations:
            bad = copy.deepcopy(records)
            mutate(bad)
            with self.assertRaises(ValueError):
                ins._validate_records(bad)
        raw = (PACKET / "records.json").read_bytes()
        for bad_raw in (b'{"bodies": {}, "bodies": {}}',
                        b'{"bodies": NaN}',
                        b'{"bodies": 329.0}',
                        b'{"bodies": true}',
                        b'{"bodies": null}'):
            with self.assertRaises(ValueError):
                ins._read_records(bad_raw)
        self.assertEqual(
            ins._read_records(raw)["bodies"]["helper"]["bytes"], 329)

    def test_manifest_tamper_refusals(self):
        good = (PACKET / "MANIFEST.sha256").read_text()
        lines = good.splitlines()
        variants = [
            good.replace("helper.hex", "../helper.hex", 1),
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
        lo, hi, _sha = ins.BODIES["helper"]
        raw = (PACKET / "helper.hex").read_bytes()
        claimed = ins._hex_exhibit(raw, "helper", lo, hi)
        self.assertEqual(len(claimed), 329)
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
            329,
        ]
        for bad in variants:
            with self.subTest(bad=repr(bad)[:40]):
                with self.assertRaises(ValueError):
                    ins._hex_exhibit(bad, "helper", lo, hi)

    def test_objdump_line_identity(self):
        parsed = ins._parse_line(GOOD)
        self.assertEqual(parsed[0], "5bb6790")
        self.assertEqual(parsed[2], "push")
        for bad in ("5bb6790: 55 push",
                    "05bb6790:\t55\tpush   rbp",
                    "5bb6790:\t55\tPUSH   rbp",
                    "5bb6790:\t5g\tpush   rbp",
                    "5bb6790:\t55\t"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    ins._parse_line(bad)

    def test_non_tiling_objdump_refused(self):
        _records, bodies, all_lines = ins._check_packet(PACKET)
        name = "helper"
        lo, hi, _sha = ins.BODIES[name]
        lines = all_lines[name]
        variants = []
        variants.append([l for l in lines if "5bb6791:" not in l])
        variants.append([
            l.replace("5bb6790:", "5bb6791:", 1)
            if "5bb6790:" in l else l for l in lines])
        # Direct-jump operand target disagreeing with its rel8.
        variants.append([
            l.replace("5bb67d7", "5bb67d8", 1)
            if "jne" in l and "5bb67d7" in l else l for l in lines])
        for variant in variants:
            with self.assertRaises(ValueError):
                rows = ins._exhibit_tuples(
                    variant, lo, hi, bodies[name])
                ins._parse_body(variant, bodies[name], lo, hi)
                if len(rows) != 99:
                    raise ValueError("strict count is not exact")
        for bad_lo, bad_hi in ((True, hi), (lo, float(hi)),
                               (hi, lo), (lo, lo)):
            with self.assertRaises(ValueError):
                ins._exhibit_tuples(lines, bad_lo, bad_hi,
                                    bodies[name])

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
        # The merged nested site() shape is preserved.
        tree = ast.parse(
            (ROOT / "tools" / "node115_lu_entry_word.py")
            .read_text())
        site = None
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef) \
                    and node.name == "site":
                mod = ast.Module(body=[node], type_ignores=[])
                ns = {"HELPER_LO": ins.HELPER_LO,
                      "HELPER_HI": ins.HELPER_HI}
                exec(compile(mod, "tool", "exec"), ns)
                site = ns["site"]
        self.assertIsNotNone(site)
        self.assertEqual(site(ins.HELPER_LO), 0)
        self.assertEqual(site(ins.HELPER_HI - 1), 328)
        for bad in (True, False, ins.HELPER_LO + 1.0, "x", None):
            with self.assertRaises(TypeError):
                site(bad)
        for bad in (0, ins.HELPER_LO - 1, ins.HELPER_HI,
                    ins.HELPER_HI + 1):
            with self.assertRaises(ValueError):
                site(bad)

    def test_tables_tamper_refused(self):
        saved = ins.GOT_EXPECTED[ins.GOT_HELPER]
        try:
            ins.GOT_EXPECTED[ins.GOT_HELPER] = saved + 1
            with self.assertRaises(ValueError):
                ins._validate_tables()
        finally:
            ins.GOT_EXPECTED[ins.GOT_HELPER] = saved
        ins._validate_tables()

    def test_symlinked_packet_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            packet = Path(tmp) / "packet"
            shutil.copytree(PACKET, packet)
            target = packet / "helper.hex"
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
            hex_path = packet / "helper.hex"
            text = hex_path.read_text()
            hex_path.write_text(
                ("00" if text[:2] != "00" else "ff") + text[2:])
            with self.assertRaisesRegex(
                    ValueError, "helper.hex"):
                ins._check_packet(packet)
        # Each needle corruption fails at its own named check.
        for offset, want in ((0xEA, "push cmpxchg"),
                             (0x111, "futex nr 202")):
            with tempfile.TemporaryDirectory() as tmp:
                packet = Path(tmp) / "packet"
                shutil.copytree(PACKET, packet)
                hex_path = packet / "helper.hex"
                raw = bytearray(bytes.fromhex(
                    hex_path.read_text().strip()))
                raw[offset] ^= 0x01
                hex_path.write_text(raw.hex() + "\n")
                with self.assertRaisesRegex(ValueError, want):
                    ins._check_packet(packet)
        with tempfile.TemporaryDirectory() as tmp:
            packet = Path(tmp) / "packet"
            shutil.copytree(PACKET, packet)
            obj = packet / "helper.objdump.txt"
            obj.write_text(obj.read_text().replace(
                "5bb6790:", "5bb6791:", 1))
            with self.assertRaises(ValueError):
                ins._check_packet(packet)
        with tempfile.TemporaryDirectory() as tmp:
            packet = Path(tmp) / "packet"
            shutil.copytree(PACKET, packet)
            rec_path = packet / "records.json"
            rec = json.loads(rec_path.read_text())
            rec["bodies"]["helper"]["bytes"] = 643
            rec_path.write_text(json.dumps(rec))
            with self.assertRaisesRegex(ValueError, "329"):
                ins._check_packet(packet)

    def test_main_fails_closed_without_binary(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "tools").mkdir()
            (root / "research" / "work-items").mkdir(parents=True)
            shutil.copy(ROOT / "tools" / "node115_lu_entry_word.py",
                        root / "tools" / "node115_lu_entry_word.py")
            shutil.copytree(
                PACKET,
                root / "research" / "work-items" / PACKET.name)
            result = subprocess.run(
                [sys.executable,
                 str(root / "tools" / "node115_lu_entry_word.py")],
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
        self.assertEqual(len(module.BODIES), 1)


if __name__ == "__main__":
    unittest.main()
