#!/usr/bin/env python3
"""Identity tests for tools/node115_lu_vtable_consumers.py.

Positive controls recompute the five packet exhibits, records and
MANIFEST without the 105MB binary; tamper controls refuse the
spellings the old loose reader aliased (duplicate keys, NaN,
float/bool counts, upper-case/spaced/re-wrapped hex, non-tiling
objdump lines, symlinked paths, lone-surrogate fail() messages).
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
PACKET = ROOT / "research" / "work-items" / \
    "RE-001-node115-lu-vtable-consumers"
GOOD = " 15d6230:\t41 57                \tpush   r15"


def load_tool():
    spec = importlib.util.spec_from_file_location(
        "node115_lu_vtable_consumers",
        ROOT / "tools" / "node115_lu_vtable_consumers.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ins = load_tool()


class IdentityTests(unittest.TestCase):
    def test_packet_positive_controls(self):
        records, bodies, all_lines = ins._check_packet(PACKET)
        self.assertEqual(records["target"]["node"], 115)
        self.assertEqual(
            {name: len(body) for name, body in bodies.items()},
            {"consumer_caller2": 224, "consumer_statemachine": 535,
             "drop_dispatch": 99, "drop_caller2": 135,
             "drop_statemachine": 135})
        for name, (lo, hi, sha) in ins.BODIES.items():
            self.assertEqual(
                hashlib.sha256(bodies[name]).hexdigest(), sha)
            strict, cont, recorded, ret = ins.EXHIBITS[name]
            self.assertEqual(
                len(ins._instruction_addrs(all_lines[name])), strict)
            rows = ins._exhibit_tuples(
                all_lines[name], lo, hi, bodies[name])
            self.assertEqual(len(rows), strict)
            self.assertEqual(strict + cont, recorded)
            calls, jumps, rets = ins._parse_body(
                all_lines[name], bodies[name], lo, hi)
            self.assertEqual(calls, list(ins.CALL_SITES[name]))
            self.assertEqual(jumps, list(ins.JUMPS[name]))
            self.assertEqual(rets, [ret])
        self.assertEqual(
            sum(len(c) for c in ins.CALL_SITES.values()), 39)
        self.assertEqual(
            sum(len(j) for j in ins.JUMPS.values()), 29)
        # Only the two drop-twin tail jumps leave their body.
        outside = [(name, site, target)
                   for name, rows in ins.JUMPS.items()
                   for site, target in rows
                   if not ins.BODIES[name][0] <= target
                   < ins.BODIES[name][1]]
        self.assertEqual(
            outside,
            [("drop_caller2", 0x15E0515, 0x15DF190),
             ("drop_statemachine", 0x15D9D05, 0x15DF190)])

    def test_twin_and_vtable_positive_controls(self):
        records, bodies, _lines = ins._check_packet(PACKET)
        self.assertEqual(bodies["drop_caller2"][6], 0x98)
        self.assertEqual(bodies["drop_statemachine"][6], 0xA0)
        self.assertEqual(
            [row["slots"]["size"] for row in records["vtables"]],
            [160, 168])
        self.assertEqual(
            [row["following_location"]["line"]
             for row in records["vtables"]], [159, 220])
        memcpy = [row for row in records["got_resolutions"]
                  if row["slot"] == "0x64df508"]
        self.assertEqual(len(memcpy), 1)
        self.assertIsNone(memcpy[0]["target"])
        slots = ins._got_slots(_lines, bodies)
        self.assertTrue(set(ins.GOT_EXPECTED) <= slots)
        self.assertIn(ins.MEMCPY_SLOT, slots)

    def test_manifest_positive_control(self):
        text = (PACKET / "MANIFEST.sha256").read_text()
        entries = ins._manifest_entries(text)
        self.assertEqual(len(entries), 16)
        self.assertEqual([name for _d, name in entries],
                         ins.MANIFEST_NAMES)
        self.assertEqual(ins._check_manifest(PACKET), 16)

    def test_census_synthetic(self):
        text = bytearray(0x200)
        # Direct E8 call to the caller-2 consumer at +0x100.
        rel = 0x15D6230 - (ins.TEXT_VA + 0x100 + 5)
        text[0x100] = 0xE8
        struct.pack_into("<i", text, 0x101, rel)
        text[0x110] = 0xE9
        struct.pack_into("<i", text, 0x111, rel)
        hits = ins._e8_census(bytes(text), ins.TEXT_VA,
                              [0x15D6230, 0x15D2FB0])
        self.assertEqual(hits, {0x15D6230: [ins.TEXT_VA + 0x100],
                                0x15D2FB0: []})
        with self.assertRaises(ValueError):
            ins._e8_census(bytes(text), ins.TEXT_VA,
                           [0x15D6230, 0x15D6230])
        with self.assertRaises(ValueError):
            ins._e8_census(bytes(text), True, [0x15D6230])
        # Rip-relative lea of the caller-2 vtable base at +0x80;
        # a non-rip-relative modrm spelling must not count.
        text[0x80:0x83] = b"\x4c\x8d\x05"
        struct.pack_into(
            "<i", text, 0x83,
            0x64012E8 - (ins.TEXT_VA + 0x80 + 7))
        text[0x90:0x93] = b"\x4c\x8d\x00"
        struct.pack_into(
            "<i", text, 0x93,
            0x64012E8 - (ins.TEXT_VA + 0x90 + 7))
        lea = ins._lea_census(bytes(text), ins.TEXT_VA,
                              [0x64012E8, 0x6401300])
        self.assertEqual(lea, {0x64012E8: [ins.TEXT_VA + 0x80],
                               0x6401300: []})
        with self.assertRaises(ValueError):
            ins._lea_census("not bytes", ins.TEXT_VA, [0x64012E8])

    def test_records_tamper_refusals(self):
        records, _bodies, _lines = ins._check_packet(PACKET)
        mutations = [
            lambda r: r["claimed_bodies"][0].__setitem__(
                "bytes", 224.0),
            lambda r: r["e8_census"][4].__setitem__("count", True),
            lambda r: r["e8_census"][4].__setitem__("count", 26),
            lambda r: r["got_resolutions"][5].__setitem__(
                "target", "0x0"),
            lambda r: r["vtables"][0]["slots"].__setitem__(
                "size", 161),
            lambda r: r["lea_sites"][2].__setitem__(
                "sites", ["0x15d6272"]),
            lambda r: r.__setitem__("extra", 1),
        ]
        for mutate in mutations:
            bad = copy.deepcopy(records)
            mutate(bad)
            with self.assertRaises(ValueError):
                ins._validate_records(bad)
        raw = (PACKET / "records.json").read_bytes()
        for bad_raw in (b'{"target": {}, "target": {}}',
                        b'{"target": NaN}',
                        b'{"target": 115.0}',
                        b'{"target": true}'):
            with self.assertRaises(ValueError):
                ins._read_records(bad_raw)
        self.assertEqual(ins._read_records(raw)["target"]["node"],
                         115)

    def test_manifest_tamper_refusals(self):
        good = (PACKET / "MANIFEST.sha256").read_text()
        lines = good.splitlines()
        variants = [
            good.replace("consumer_caller2.hex",
                         "../consumer_caller2.hex", 1),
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
        self.assertEqual(len(ins._manifest_entries(good)), 16)

    def test_hex_exhibit_identity(self):
        lo, hi, _sha = ins.BODIES["consumer_caller2"]
        raw = (PACKET / "consumer_caller2.hex").read_bytes()
        claimed = ins._hex_exhibit(raw, "consumer_caller2", lo, hi)
        self.assertEqual(len(claimed), 224)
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
            224,
        ]
        for bad in variants:
            with self.subTest(bad=repr(bad)[:40]):
                with self.assertRaises(ValueError):
                    ins._hex_exhibit(bad, "consumer_caller2", lo, hi)

    def test_objdump_line_identity(self):
        parsed = ins._parse_line(GOOD)
        self.assertEqual(parsed[0], "15d6230")
        self.assertEqual(parsed[2], "push")
        for bad in ("15d6230: 41 57 push",
                    "015d6230:\t41 57\tpush   r15",
                    "15d6230:\t41 57\tPUSH   r15",
                    "15d6230:\t41 5g\tpush   r15",
                    "15d6230:\t41 57\t"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    ins._parse_line(bad)

    def test_non_tiling_objdump_refused(self):
        _records, bodies, all_lines = ins._check_packet(PACKET)
        name = "consumer_caller2"
        lo, hi, _sha = ins.BODIES[name]
        lines = all_lines[name]
        variants = []
        variants.append([l for l in lines if "15d6232:" not in l])
        variants.append([
            l.replace("15d6230:", "15d6231:", 1)
            if "15d6230:" in l else l for l in lines])
        # Direct-jump operand target disagreeing with its rel8.
        variants.append([
            l.replace("15d6298", "15d6299", 1)
            if "je" in l and "15d6298" in l else l for l in lines])
        for variant in variants:
            with self.assertRaises(ValueError):
                rows = ins._exhibit_tuples(
                    variant, lo, hi, bodies[name])
                ins._parse_body(variant, bodies[name], lo, hi)
                if len(rows) != 58:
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
        with self.assertRaisesRegex(SystemExit, "FAIL: checked"):
            ins.fail("checked fact")

    def test_tables_tamper_refused(self):
        saved = ins.GOT_EXPECTED[0x64DF480]
        try:
            ins.GOT_EXPECTED[0x64DF480] = saved + 1
            with self.assertRaises(ValueError):
                ins._validate_tables()
        finally:
            ins.GOT_EXPECTED[0x64DF480] = saved
        ins._validate_tables()

    def test_symlinked_packet_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            packet = Path(tmp) / "packet"
            shutil.copytree(PACKET, packet)
            target = packet / "consumer_caller2.hex"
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
            hex_path = packet / "consumer_caller2.hex"
            text = hex_path.read_text()
            hex_path.write_text(
                ("00" if text[:2] != "00" else "ff") + text[2:])
            with self.assertRaisesRegex(
                    ValueError, "consumer_caller2.hex"):
                ins._check_packet(packet)
        with tempfile.TemporaryDirectory() as tmp:
            packet = Path(tmp) / "packet"
            shutil.copytree(PACKET, packet)
            obj = packet / "drop_dispatch.objdump.txt"
            obj.write_text(obj.read_text().replace(
                "15dacd0:", "15dacd1:", 1))
            with self.assertRaises(ValueError):
                ins._check_packet(packet)
        with tempfile.TemporaryDirectory() as tmp:
            packet = Path(tmp) / "packet"
            shutil.copytree(PACKET, packet)
            rec_path = packet / "records.json"
            rec = json.loads(rec_path.read_text())
            rec["e8_census"][4]["count"] = 26
            rec_path.write_text(json.dumps(rec))
            with self.assertRaises(ValueError):
                ins._check_packet(packet)

    def test_main_fails_closed_without_binary(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "tools").mkdir()
            (root / "research" / "work-items").mkdir(parents=True)
            shutil.copy(ROOT / "tools" / "node115_lu_vtable_consumers.py",
                        root / "tools" / "node115_lu_vtable_consumers.py")
            shutil.copytree(
                PACKET,
                root / "research" / "work-items" / PACKET.name)
            result = subprocess.run(
                [sys.executable,
                 str(root / "tools" / "node115_lu_vtable_consumers.py")],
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
        self.assertEqual(len(module.BODIES), 5)


if __name__ == "__main__":
    unittest.main()
