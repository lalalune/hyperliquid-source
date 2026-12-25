#!/usr/bin/env python3
"""Identity tests for tools/node115_lu_qtable_slot8.py.

Positive controls recompute the packet exhibits, records and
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
    "RE-001-node115-lu-qtable-slot8"
GOOD = " 5cfdce0:\tf0 48 ff 47 f0       \tlock inc QWORD PTR [rdi-0x10]"


def load_tool():
    spec = importlib.util.spec_from_file_location(
        "node115_lu_qtable_slot8",
        ROOT / "tools" / "node115_lu_qtable_slot8.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ins = load_tool()


class IdentityTests(unittest.TestCase):
    def test_packet_positive_controls(self):
        records, bodies, all_lines = ins._check_packet(PACKET)
        self.assertEqual(
            {name: len(body) for name, body in bodies.items()},
            {"slot0_clone": 20, "slot8_wake": 209,
             "slot2_wake_by_ref": 160, "slot3_drop": 27})
        for name, (lo, hi, sha) in ins.BODIES.items():
            self.assertEqual(
                hashlib.sha256(bodies[name]).hexdigest(), sha)
            strict, cont, ret = ins.EXHIBITS[name]
            self.assertEqual(cont, 0)
            self.assertEqual(
                records["bodies"][name]["instructions"],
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
            sum(len(c) for c in ins.CALL_SITES.values()), 12)
        self.assertEqual(
            sum(len(j) for j in ins.JUMPS.values()), 21)
        # Every exhibited jump stays inside its exhibit.
        outside = [(name, site, target)
                   for name, rows in ins.JUMPS.items()
                   for site, target in rows
                   if not ins.BODIES[name][0] <= target
                   < ins.BODIES[name][1]]
        self.assertEqual(outside, [])
        # The Q-table slots name the four bodies in order.
        self.assertEqual(
            [ins.TABLE_SLOTS[off] for off in sorted(ins.TABLE_SLOTS)],
            [ins.BODIES[name][0] for name in ins.BODIES])

    def test_census_and_got_positive_controls(self):
        records, bodies, lines = ins._check_packet(PACKET)
        self.assertEqual(len(ins.CENSUS_LEA), 11)
        self.assertEqual(
            {key: len(sites) for key, sites in ins.CENSUS_E8.items()},
            {"e8_slot0_clone": 0, "e8_slot8_wake": 0,
             "e8_slot2_wake_by_ref": 2, "e8_slot3_drop": 6,
             "e8_proceed": 2})
        self.assertEqual(len(records["census"]["lea_table"]), 11)
        slots = ins._got_slots(lines, bodies)
        self.assertTrue(slots)
        self.assertTrue(slots <= set(ins.GOT_EXPECTED))

    def test_manifest_positive_control(self):
        text = (PACKET / "MANIFEST.sha256").read_text()
        entries = ins._manifest_entries(text)
        self.assertEqual(len(entries), 14)
        self.assertEqual([name for _d, name in entries],
                         ins.MANIFEST_NAMES)
        self.assertEqual(ins._check_manifest(PACKET), 14)

    def test_census_synthetic(self):
        text = bytearray(0x200)
        # lea rax,[rip+disp] naming the Q table at +0x80; the
        # same bytes one slot off must not count.
        text[0x80:0x83] = b"\x48\x8d\x05"
        struct.pack_into(
            "<i", text, 0x83, ins.TABLE - (ins.TEXT_VA + 0x80 + 7))
        text[0x90:0x93] = b"\x48\x8d\x05"
        struct.pack_into(
            "<i", text, 0x93, ins.TABLE + 8 - (ins.TEXT_VA + 0x90 + 7))
        # Direct E8 calls to slot3_drop and proceed; E9 to
        # slot8_wake must not count.
        for off, target in ((0x100, 0x5CFD5E0), (0x110, 0x5CFC310)):
            text[off] = 0xE8
            struct.pack_into(
                "<i", text, off + 1, target - (ins.TEXT_VA + off + 5))
        text[0x120] = 0xE9
        struct.pack_into(
            "<i", text, 0x121, 0x5CFD8C0 - (ins.TEXT_VA + 0x120 + 5))
        lea, e8 = ins._census(bytes(text), ins.TEXT_VA)
        self.assertEqual(lea, [ins.TEXT_VA + 0x80])
        self.assertEqual(e8["e8_slot3_drop"], [ins.TEXT_VA + 0x100])
        self.assertEqual(e8["e8_proceed"], [ins.TEXT_VA + 0x110])
        self.assertEqual(e8["e8_slot8_wake"], [])
        with self.assertRaises(ValueError):
            ins._census(bytes(text), True)
        with self.assertRaises(ValueError):
            ins._census("not bytes", ins.TEXT_VA)

    def test_records_tamper_refusals(self):
        records, _bodies, _lines = ins._check_packet(PACKET)
        mutations = [
            lambda r: r["bodies"]["slot8_wake"].__setitem__(
                "bytes", 209.0),
            lambda r: r["panic_location"].__setitem__("line", True),
            lambda r: r["census"]["lea_table"].__setitem__(
                0, "0x158ce17"),
            lambda r: r["got"].__setitem__(
                "0x64ec188", "0x5bb42e1"),
            lambda r: r["table"]["slots"].__setitem__(
                "+0x8", "0x5cfd8c1"),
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
                        b'{"bodies": 209.0}',
                        b'{"bodies": true}',
                        b'{"bodies": null}'):
            with self.assertRaises(ValueError):
                ins._read_records(bad_raw)
        self.assertEqual(
            ins._read_records(raw)["bodies"]["slot8_wake"]["bytes"],
            209)

    def test_manifest_tamper_refusals(self):
        good = (PACKET / "MANIFEST.sha256").read_text()
        lines = good.splitlines()
        variants = [
            good.replace("slot8_wake.hex", "../slot8_wake.hex", 1),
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
        self.assertEqual(len(ins._manifest_entries(good)), 14)

    def test_hex_exhibit_identity(self):
        lo, hi, _sha = ins.BODIES["slot8_wake"]
        raw = (PACKET / "slot8_wake.hex").read_bytes()
        claimed = ins._hex_exhibit(raw, "slot8_wake", lo, hi)
        self.assertEqual(len(claimed), 209)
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
            209,
        ]
        for bad in variants:
            with self.subTest(bad=repr(bad)[:40]):
                with self.assertRaises(ValueError):
                    ins._hex_exhibit(bad, "slot8_wake", lo, hi)

    def test_objdump_line_identity(self):
        parsed = ins._parse_line(GOOD)
        self.assertEqual(parsed[0], "5cfdce0")
        self.assertEqual(parsed[2], "lock")
        for bad in ("5cfdce0: f0 lock",
                    "05cfdce0:\tf0\tlock inc QWORD PTR [rdi-0x10]",
                    "5cfdce0:\tf0\tLOCK inc QWORD PTR [rdi-0x10]",
                    "5cfdce0:\tf0\t",
                    "5cfdce0:\tfg\tlock inc QWORD PTR [rdi-0x10]"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    ins._parse_line(bad)

    def test_non_tiling_objdump_refused(self):
        _records, bodies, all_lines = ins._check_packet(PACKET)
        name = "slot8_wake"
        lo, hi, _sha = ins.BODIES[name]
        lines = all_lines[name]
        variants = []
        variants.append([l for l in lines if "5cfd8c2:" not in l])
        variants.append([
            l.replace("5cfd8c0:", "5cfd8c1:", 1)
            if "5cfd8c0:" in l else l for l in lines])
        for variant in variants:
            with self.assertRaises(ValueError):
                rows = ins._exhibit_tuples(
                    variant, lo, hi, bodies[name])
                ins._parse_body(variant, bodies[name], lo, hi)
                if len(rows) != 61:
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

    def test_digest_exact_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "data.bin"
            target.write_bytes(b"qtable")
            self.assertEqual(
                ins.digest(target),
                hashlib.sha256(b"qtable").hexdigest())
            link = Path(tmp) / "link.bin"
            try:
                link.symlink_to(target)
            except (OSError, NotImplementedError):
                self.skipTest("symlinks unavailable")
            with self.assertRaises(ValueError):
                ins.digest(link)
            with self.assertRaises(ValueError):
                ins.digest(Path(tmp) / "missing.bin")

    def test_tables_tamper_refused(self):
        saved = ins.TABLE_SLOTS[0x8]
        try:
            ins.TABLE_SLOTS[0x8] = saved + 1
            with self.assertRaises(ValueError):
                ins._validate_tables()
        finally:
            ins.TABLE_SLOTS[0x8] = saved
        ins._validate_tables()

    def test_symlinked_packet_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            packet = Path(tmp) / "packet"
            shutil.copytree(PACKET, packet)
            target = packet / "slot8_wake.hex"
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
            hex_path = packet / "slot8_wake.hex"
            text = hex_path.read_text()
            hex_path.write_text(
                ("00" if text[:2] != "00" else "ff") + text[2:])
            with self.assertRaisesRegex(
                    ValueError, "slot8_wake.hex"):
                ins._check_packet(packet)
        # The xchg-state immediate (body offset 13) is pinned too.
        with tempfile.TemporaryDirectory() as tmp:
            packet = Path(tmp) / "packet"
            shutil.copytree(PACKET, packet)
            hex_path = packet / "slot8_wake.hex"
            raw = bytearray(bytes.fromhex(
                hex_path.read_text().strip()))
            self.assertEqual(raw[13], 0x02)
            raw[13] = 0x03
            hex_path.write_text(raw.hex() + "\n")
            with self.assertRaisesRegex(
                    ValueError, "slot8_wake.hex"):
                ins._check_packet(packet)
        with tempfile.TemporaryDirectory() as tmp:
            packet = Path(tmp) / "packet"
            shutil.copytree(PACKET, packet)
            obj = packet / "slot8_wake.objdump.txt"
            obj.write_text(obj.read_text().replace(
                "5cfd8c0:", "5cfd8c1:", 1))
            with self.assertRaises(ValueError):
                ins._check_packet(packet)
        with tempfile.TemporaryDirectory() as tmp:
            packet = Path(tmp) / "packet"
            shutil.copytree(PACKET, packet)
            rec_path = packet / "records.json"
            rec = json.loads(rec_path.read_text())
            rec["bodies"]["slot8_wake"]["bytes"] = 643
            rec_path.write_text(json.dumps(rec))
            with self.assertRaises(ValueError):
                ins._check_packet(packet)

    def test_main_fails_closed_without_binary(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "tools").mkdir()
            (root / "research" / "work-items").mkdir(parents=True)
            shutil.copy(ROOT / "tools" / "node115_lu_qtable_slot8.py",
                        root / "tools" / "node115_lu_qtable_slot8.py")
            shutil.copytree(
                PACKET,
                root / "research" / "work-items" / PACKET.name)
            result = subprocess.run(
                [sys.executable,
                 str(root / "tools" / "node115_lu_qtable_slot8.py")],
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
        self.assertEqual(len(module.BODIES), 4)


if __name__ == "__main__":
    unittest.main()
