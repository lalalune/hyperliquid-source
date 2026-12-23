#!/usr/bin/env python3
"""Identity tests for tools/node115_lu_tag_meaning.py.

Positive controls recompute the two packet exhibits, records and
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
    "RE-001-node115-lu-tag-meaning"
GOOD = " 5cf2d30:\t55                   \tpush   rbp"


def load_tool():
    spec = importlib.util.spec_from_file_location(
        "node115_lu_tag_meaning",
        ROOT / "tools" / "node115_lu_tag_meaning.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ins = load_tool()


class IdentityTests(unittest.TestCase):
    def test_packet_positive_controls(self):
        records, bodies, all_lines = ins._check_packet(PACKET)
        self.assertEqual(records["target"]["name"], "node #115")
        self.assertEqual(
            {name: len(body) for name, body in bodies.items()},
            {"helper": 703, "callsite": 87})
        for name, (lo, hi, sha) in ins.BODIES.items():
            self.assertEqual(
                hashlib.sha256(bodies[name]).hexdigest(), sha)
            strict, cont, ret = ins.EXHIBITS[name]
            self.assertEqual(
                len(ins._instruction_addrs(all_lines[name])), strict)
            rows = ins._exhibit_tuples(
                all_lines[name], lo, hi, bodies[name])
            self.assertEqual(len(rows), strict)
            calls, jumps, rets = ins._parse_body(
                all_lines[name], bodies[name], lo, hi)
            self.assertEqual(calls, list(ins.CALL_SITES[name]))
            self.assertEqual(jumps, list(ins.JUMPS[name]))
            self.assertEqual(rets, [] if ret is None else [ret])
        self.assertEqual(
            sum(len(c) for c in ins.CALL_SITES.values()), 16)
        self.assertEqual(
            sum(len(j) for j in ins.JUMPS.values()), 25)
        # Every exhibited jump stays inside its exhibit.
        outside = [(name, site, target)
                   for name, rows in ins.JUMPS.items()
                   for site, target in rows
                   if not ins.BODIES[name][0] <= target
                   < ins.BODIES[name][1]]
        self.assertEqual(outside, [])

    def test_tls_and_census_positive_controls(self):
        records, bodies, lines = ins._check_packet(PACKET)
        self.assertEqual(
            ins.validate_tls_record(bodies["helper"], records),
            {"r15": "-0x1130", "state_byte": "fs:[-0x10e8]",
             "word": "fs:[-0x10ec]", "byte": "fs:[-0x10eb]"})
        self.assertEqual(len(ins.CENSUS_SITES), 27)
        self.assertIn(0x15D5F41, ins.CENSUS_SITES)
        slots = ins._got_slots(lines, bodies)
        self.assertTrue(set(ins.GOT_EXPECTED) <= slots)
        self.assertEqual(
            [row["line"] for row in records["locations"]],
            [549, 539, 467])

    def test_manifest_positive_control(self):
        text = (PACKET / "MANIFEST.sha256").read_text()
        entries = ins._manifest_entries(text)
        self.assertEqual(len(entries), 11)
        self.assertEqual([name for _d, name in entries],
                         ins.MANIFEST_NAMES)
        self.assertEqual(ins._check_manifest(PACKET), 11)

    def test_census_synthetic(self):
        text = bytearray(0x200)
        # Indirect ff15 call through the census slot at +0x100;
        # an ff25 spelling must not count.
        rel = ins.CENSUS_SLOT - (ins.TEXT_VA + 0x100 + 6)
        text[0x100:0x102] = b"\xff\x15"
        struct.pack_into("<i", text, 0x102, rel)
        text[0x110:0x112] = b"\xff\x25"
        struct.pack_into("<i", text, 0x112, rel - 0x10)
        hits = ins._ff15_census(bytes(text), ins.TEXT_VA,
                                ins.CENSUS_SLOT)
        self.assertEqual(hits, [ins.TEXT_VA + 0x100])
        with self.assertRaises(ValueError):
            ins._ff15_census(bytes(text), True, ins.CENSUS_SLOT)
        with self.assertRaises(ValueError):
            ins._ff15_census("not bytes", ins.TEXT_VA,
                             ins.CENSUS_SLOT)
        # Direct E8 call to the helper at +0x80; E9 must not count.
        rel = ins.BODIES["helper"][0] - (ins.TEXT_VA + 0x80 + 5)
        text[0x80] = 0xE8
        struct.pack_into("<i", text, 0x81, rel)
        text[0x90] = 0xE9
        struct.pack_into("<i", text, 0x91, rel - 0x10)
        e8 = ins._e8_census(bytes(text), ins.TEXT_VA,
                            [ins.BODIES["helper"][0]])
        self.assertEqual(e8, {ins.BODIES["helper"][0]:
                              [ins.TEXT_VA + 0x80]})
        with self.assertRaises(ValueError):
            ins._e8_census(bytes(text), ins.TEXT_VA,
                           [ins.BODIES["helper"][0]] * 2)

    def test_records_tamper_refusals(self):
        records, _bodies, _lines = ins._check_packet(PACKET)
        mutations = [
            lambda r: r["helper"].__setitem__("bytes", 703.0),
            lambda r: r["got_census"].__setitem__(
                "indirect_call_sites", True),
            lambda r: r["got_census"].__setitem__(
                "indirect_call_sites", 28),
            lambda r: r["got_census"]["sites"].__setitem__(
                0, "0x14f919d"),
            lambda r: r["locations"][0].__setitem__("line", 550),
            lambda r: r["tls"].__setitem__("r15", "-0x130"),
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
                        b'{"target": true}',
                        b'{"target": null}'):
            with self.assertRaises(ValueError):
                ins._read_records(bad_raw)
        self.assertEqual(ins._read_records(raw)["target"]["bytes"],
                         105896032)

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
        self.assertEqual(len(ins._manifest_entries(good)), 11)

    def test_hex_exhibit_identity(self):
        lo, hi, _sha = ins.BODIES["helper"]
        raw = (PACKET / "helper.hex").read_bytes()
        claimed = ins._hex_exhibit(raw, "helper", lo, hi)
        self.assertEqual(len(claimed), 703)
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
            703,
        ]
        for bad in variants:
            with self.subTest(bad=repr(bad)[:40]):
                with self.assertRaises(ValueError):
                    ins._hex_exhibit(bad, "helper", lo, hi)

    def test_objdump_line_identity(self):
        parsed = ins._parse_line(GOOD)
        self.assertEqual(parsed[0], "5cf2d30")
        self.assertEqual(parsed[2], "push")
        for bad in ("5cf2d30: 55 push",
                    "05cf2d30:\t55\tpush   rbp",
                    "5cf2d30:\t55\tPUSH   rbp",
                    "5cf2d30:\t5g\tpush   rbp",
                    "5cf2d30:\t55\t"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    ins._parse_line(bad)

    def test_non_tiling_objdump_refused(self):
        _records, bodies, all_lines = ins._check_packet(PACKET)
        name = "callsite"
        lo, hi, _sha = ins.BODIES[name]
        lines = all_lines[name]
        variants = []
        variants.append([l for l in lines if "15d5f3b:" not in l])
        variants.append([
            l.replace("15d5f37:", "15d5f38:", 1)
            if "15d5f37:" in l else l for l in lines])
        # Direct-jump operand target disagreeing with its rel8.
        variants.append([
            l.replace("15d5f8a", "15d5f8b", 1)
            if "jne" in l and "15d5f8a" in l else l for l in lines])
        for variant in variants:
            with self.assertRaises(ValueError):
                rows = ins._exhibit_tuples(
                    variant, lo, hi, bodies[name])
                ins._parse_body(variant, bodies[name], lo, hi)
                if len(rows) != 26:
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

    def test_text_at_exact_int_args(self):
        # The merged exact-int shape is preserved.
        for args in ((True, 4, 0), (0x1000, True, 0),
                     (0x1000, 4, True), (4096.0, 4, 0),
                     ("4096", 4, 0), (0x1000, 4, None)):
            with self.assertRaises(TypeError):
                ins.text_at(*args)
        for args in ((0x1000, -1, 0), (0, 4, 0x1000),
                     (0x1000, 4, -1), (-1, 4, 0)):
            with self.assertRaises(ValueError):
                ins.text_at(*args)

    def test_tables_tamper_refused(self):
        saved = ins.GOT_EXPECTED[0x64E0858]
        try:
            ins.GOT_EXPECTED[0x64E0858] = saved + 1
            with self.assertRaises(ValueError):
                ins._validate_tables()
        finally:
            ins.GOT_EXPECTED[0x64E0858] = saved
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
        with tempfile.TemporaryDirectory() as tmp:
            packet = Path(tmp) / "packet"
            shutil.copytree(PACKET, packet)
            obj = packet / "callsite.objdump.txt"
            obj.write_text(obj.read_text().replace(
                "15d5f37:", "15d5f38:", 1))
            with self.assertRaises(ValueError):
                ins._check_packet(packet)
        with tempfile.TemporaryDirectory() as tmp:
            packet = Path(tmp) / "packet"
            shutil.copytree(PACKET, packet)
            rec_path = packet / "records.json"
            rec = json.loads(rec_path.read_text())
            rec["got_census"]["indirect_call_sites"] = 28
            rec_path.write_text(json.dumps(rec))
            with self.assertRaises(ValueError):
                ins._check_packet(packet)

    def test_main_fails_closed_without_binary(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "tools").mkdir()
            (root / "research" / "work-items").mkdir(parents=True)
            shutil.copy(ROOT / "tools" / "node115_lu_tag_meaning.py",
                        root / "tools" / "node115_lu_tag_meaning.py")
            shutil.copytree(
                PACKET,
                root / "research" / "work-items" / PACKET.name)
            result = subprocess.run(
                [sys.executable,
                 str(root / "tools" / "node115_lu_tag_meaning.py")],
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
        self.assertEqual(len(module.BODIES), 2)


if __name__ == "__main__":
    unittest.main()
