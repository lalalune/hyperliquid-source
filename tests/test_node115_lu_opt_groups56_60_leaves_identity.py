#!/usr/bin/env python3
"""Identity tests for tools/node115_lu_opt_groups56_60_leaves.py.

Positive controls recompute the packet exhibits/records/MANIFEST
without the 105MB binary; tamper controls refuse the spellings the
old loose reader aliased (duplicate keys, NaN, float/bool counts,
mixed-key mappings, non-tiling objdump lines, symlinked paths,
int-aliased/reversed/cyclic claimed ranges).
"""
import contextlib
import copy
import hashlib
import importlib.util
import io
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
    "RE-001-node115-lu-opt-groups56-60-leaves"
COUNTS = {"prof_leak": 36, "prof_leak_error": 36, "prof_accum": 36,
          "prof_recent_alloc_max": 147, "prof_stats": 36}
GOOD = "6374192:\t48 8d 05 6a f4 39 00 \tlea    0x39f46a(%rip),%rax        # 6713603 <x>"


def load_tool():
    spec = importlib.util.spec_from_file_location(
        "node115_lu_opt_groups56_60_leaves",
        ROOT / "tools" / "node115_lu_opt_groups56_60_leaves.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ins = load_tool()


class IdentityTests(unittest.TestCase):
    def test_packet_positive_controls(self):
        records, exhibits = ins._check_packet(PACKET)
        self.assertEqual(records["packet_number"], 273)
        self.assertEqual(records["totals"], {"bytes": 1071,
                                              "strict": 291})
        self.assertEqual(records["leaves_remaining_after"], 111)
        self.assertEqual(records["opt_children_count"], 65)
        total_b = total_lines = 0
        for name in ins.EXHIBIT_NAMES:
            start, end, strict, sha = ins.EXHIBITS[name]
            raw, lines = exhibits[name]
            self.assertEqual(len(raw), end - start, name)
            self.assertEqual(hashlib.sha256(raw).hexdigest(), sha, name)
            self.assertEqual(len(ins._instruction_addrs(lines)),
                             COUNTS[name], name)
            self.assertEqual(strict, COUNTS[name], name)
            rows = ins._exhibit_tuples(lines, start, end, raw)
            self.assertEqual(len(rows), COUNTS[name], name)
            calls, jumps, rets = ins._parse_body(lines, raw, start, end)
            self.assertEqual(calls, list(ins.CALLS[name]), name)
            self.assertEqual(jumps, list(ins.JUMPS[name]), name)
            self.assertEqual(rets, list(ins.RET_SITES[name]), name)
            total_b += len(raw)
            total_lines += len(lines) and COUNTS[name]
        self.assertEqual((total_b, total_lines), (1071, 291))
        self.assertEqual(sum(len(t) for t in ins.CALLS.values()), 5)
        self.assertEqual(sum(len(t) for t in ins.JUMPS.values()), 52)
        self.assertEqual(ins.CALL_TARGET, 0x63F0D70)

    def test_manifest_positive_control(self):
        text = (PACKET / "MANIFEST.sha256").read_text()
        entries = ins._manifest_entries(text)
        self.assertEqual(len(entries), 16)
        self.assertEqual([name for _d, name in entries],
                         ins.MANIFEST_NAMES)
        self.assertEqual(ins._check_manifest(PACKET), 16)

    def test_records_claimed_ranges(self):
        got = ins.collect_ranges(PACKET / "records.json")
        self.assertEqual(sorted(got), sorted(
            (ins.EXHIBITS[n][0], ins.EXHIBITS[n][1])
            for n in ins.EXHIBIT_NAMES))
        # Cited anchors claim nothing through the collector.
        for anchor in ins.ANCHORS:
            self.assertNotIn(anchor, got)

    def test_collector_semantics(self):
        out = []
        ins._collect_ranges(
            {"exhibits": [{"range": ["0x6374170", "0x63741f6"]}],
             "cited": [{"range": "0x63b8820..0x63b8d85"}],
             "fde": ["0x6374170", "0x63741f6"],
             "windows": {"w": {"start": "0x1000", "end": "0x2000"}}},
            out)
        self.assertEqual(sorted(out), [(0x1000, 0x2000),
                                       (0x6374170, 0x63741F6)])

    def test_collector_tamper_refusals(self):
        bad_records = [
            {"exhibits": [{"range": [104284528, 104284662]}]},
            {"exhibits": [{"range": ["0x63741F6", "0x6374170"]}]},
            {"exhibits": [{"range": ["0x63741f6", "0x6374170"]}]},
            {"exhibits": [{"range": "0x6374170 .. 0x63741f6"}]},
            {"exhibits": [{"range": ["06374170", "0x63741f6"]}]},
            {"exhibits": "prof_leak"},
            {"exhibits": [42]},
            {1: {"range": ["0x1000", "0x2000"]}},
        ]
        for bad in bad_records:
            with self.subTest(bad=repr(bad)[:60]):
                with self.assertRaises(ValueError):
                    ins._collect_ranges(bad, [])
        cyclic = {"exhibits": []}
        cyclic["self"] = cyclic
        with self.assertRaises(ValueError):
            ins._collect_ranges(cyclic, [])
        with self.assertRaises(TypeError):
            ins._collect_ranges({}, ())
        for bad in (123, None, ["records.json"]):
            with self.assertRaises(ValueError):
                ins.collect_ranges(bad)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "records.json"
            path.write_text('{"exhibits": [{"range": [16, 32]}]}')
            with self.assertRaises(ValueError):
                ins.collect_ranges(path)
            path.write_text('not json')
            with self.assertRaises(ValueError):
                ins.collect_ranges(path)

    def test_records_tamper_refusals(self):
        records, _exhibits = ins._check_packet(PACKET)
        mutations = [
            lambda r: r["totals"].__setitem__("bytes", 1071.0),
            lambda r: r.__setitem__("leaves_remaining_after", True),
            lambda r: r["exhibits"][0].__setitem__("strict", 37),
            lambda r: r["exhibits"][0].__setitem__(
                "value_slot", "0x6713604"),
            lambda r: r["exhibits"][0].__setitem__(
                "range", [104284528, 104284662]),
            lambda r: r.__setitem__("extra", 1),
            lambda r: r["cited"].pop(),
        ]
        for mutate in mutations:
            bad = copy.deepcopy(records)
            mutate(bad)
            with self.assertRaises(ValueError):
                ins._validate_records(bad)
        raw = (PACKET / "records.json").read_bytes()
        for bad_raw in (b'{"packet": "x", "packet": "y"}',
                        b'{"packet_number": NaN}',
                        b'{"packet_number": 273.0}'):
            with self.assertRaises(ValueError):
                ins._read_records(bad_raw)
        self.assertEqual(ins._read_records(raw)["packet_number"], 273)

    def test_manifest_tamper_refusals(self):
        good = (PACKET / "MANIFEST.sha256").read_text()
        lines = good.splitlines()
        variants = [
            good.replace("prof_leak.hex", "../prof_leak.hex", 1),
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
        raw = (PACKET / "prof_leak.hex").read_bytes()
        claimed = ins._hex_exhibit(raw, "prof_leak.hex")
        self.assertEqual(len(claimed), 134)
        self.assertEqual(claimed[:4], bytes.fromhex("f30f1efa"))
        for bad in (b"", "f30f1efa", None, 134):
            with self.assertRaises(ValueError):
                ins._hex_exhibit(bad, "prof_leak.hex")
        flipped = bytearray(raw)
        flipped[10] ^= 0xFF
        self.assertNotEqual(
            hashlib.sha256(bytes(flipped)).hexdigest(),
            ins.EXHIBITS["prof_leak"][3])

    def test_objdump_line_identity(self):
        parsed = ins._parse_line(GOOD)
        self.assertEqual(parsed[0], "6374192")
        self.assertEqual(parsed[2], "lea")
        for bad in ("6374192: 48 8d 05 lea",
                    "06374192:\t48 8d 05\tlea",
                    "6374192:\t48 8D 05\tlea",
                    "6374192:\t48 8d 05\t",
                    "6374192:\t48 8d 05\tLEA"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    ins._parse_line(bad)

    def test_objdump_range_identity(self):
        start, end = ins.EXHIBITS["prof_leak"][:2]
        self.assertEqual(
            len(ins._instruction_addrs(
                ins._objdump_lines(start, end, PACKET))), 36)
        for lo, hi in ((True, end), (start, float(end)),
                       ("0x6374170", end)):
            with self.assertRaises(TypeError):
                ins._objdump_lines(lo, hi, PACKET)
        for lo, hi in ((end, start), (start, start),
                       (start, end + 1), (0x1000, 0x2000)):
            with self.assertRaises(ValueError):
                ins._objdump_lines(lo, hi, PACKET)

    def test_non_tiling_objdump_refused(self):
        start, end, _strict, _sha = ins.EXHIBITS["prof_leak"]
        lines = ins._objdump_lines(start, end, PACKET)
        claimed = (PACKET / "prof_leak.hex").read_bytes()
        variants = []
        dropped = [l for l in lines if "6374186:" not in l]
        variants.append(dropped)
        respelled = [l.replace("6374170", "6374171", 1)
                     if "6374170:" in l else l for l in lines]
        variants.append(respelled)
        bad_target = [l.replace("63f0d70", "63f0d71", 1)
                      if "call" in l else l for l in lines]
        variants.append(bad_target)
        for variant in variants:
            with self.assertRaises(ValueError):
                rows = ins._exhibit_tuples(variant, start, end, claimed)
                ins._parse_body(variant, claimed, start, end)
                if len(rows) != 36:
                    raise ValueError("strict count is not exact")

    def test_e8_census_synthetic(self):
        text = bytearray(0x200)
        # E8 at offset 0x100 (va 0x1419400) -> prof_leak handler.
        target = ins.EXHIBITS["prof_leak"][0]
        rel = target - (0x1419300 + 0x100 + 5)
        text[0x100] = 0xE8
        struct.pack_into("<i", text, 0x101, rel)
        # E9 decoy to the same target is not an E8 entry.
        text[0x110] = 0xE9
        struct.pack_into("<i", text, 0x111,
                         target - (0x1419300 + 0x110 + 5))
        hits = ins._e8_census(bytes(text), 0x1419300,
                              [target, ins.EXHIBITS["prof_stats"][0]])
        self.assertEqual(hits, {target: 1,
                                ins.EXHIBITS["prof_stats"][0]: 0})
        with self.assertRaises(ValueError):
            ins._e8_census(bytes(text), 0x1419300, [target, target])
        with self.assertRaises(ValueError):
            ins._e8_census(bytes(text), True, [target])

    def test_find_root_identity(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertIsNone(ins.find_root(tmp))
            nested = Path(tmp) / "a" / "b"
            nested.mkdir(parents=True)
            binary = Path(tmp) / "artifacts" / "node" / "115"
            binary.mkdir(parents=True)
            (binary / "hl-node").write_bytes(b"x")
            self.assertEqual(ins.find_root(str(nested)), tmp)
        for bad in (123, None, b"/tmp"):
            with self.assertRaises(ValueError):
                ins.find_root(bad)

    def test_tables_tamper_refused(self):
        saved = ins.NOP_COUNTS["prof_recent_alloc_max"]
        try:
            ins.NOP_COUNTS["prof_recent_alloc_max"] = saved + 1
            with self.assertRaises(ValueError):
                ins._validate_tables()
        finally:
            ins.NOP_COUNTS["prof_recent_alloc_max"] = saved
        ins._validate_tables()

    def test_symlinked_packet_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            packet = Path(tmp) / "packet"
            shutil.copytree(PACKET, packet)
            target = packet / "prof_leak.hex"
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
            hex_path = packet / "prof_leak.hex"
            flipped = bytearray(hex_path.read_bytes())
            flipped[10] ^= 0xFF
            hex_path.write_bytes(bytes(flipped))
            with self.assertRaises(ValueError):
                ins._check_packet(packet)
        with tempfile.TemporaryDirectory() as tmp:
            packet = Path(tmp) / "packet"
            shutil.copytree(PACKET, packet)
            obj = packet / "prof_stats.objdump.txt"
            obj.write_text(obj.read_text().replace(
                "63744b0:", "63744b1:", 1))
            with self.assertRaises(ValueError):
                ins._check_packet(packet)

    def test_main_fails_closed_without_binary(self):
        env = dict(os.environ)
        with tempfile.TemporaryDirectory() as tmp:
            env["HL273_ROOT"] = tmp
            env["HL273_BIN"] = os.path.join(tmp, "no-such-binary")
            result = subprocess.run(
                [sys.executable,
                 str(ROOT / "tools" /
                     "node115_lu_opt_groups56_60_leaves.py")],
                capture_output=True, text=True, env=env)
        self.assertEqual(result.returncode, 1)
        self.assertIn("FAIL:", result.stdout)
        self.assertIn("VERIFIER FAIL:", result.stdout)

    def test_import_reads_nothing(self):
        # Re-importing under a bogus cwd must not touch the packet.
        with tempfile.TemporaryDirectory() as tmp:
            cwd = os.getcwd()
            try:
                os.chdir(tmp)
                module = load_tool()
            finally:
                os.chdir(cwd)
        self.assertEqual(module.SLUG, ins.SLUG)
        self.assertEqual(len(module.LEAVES), 5)


if __name__ == "__main__":
    unittest.main()
