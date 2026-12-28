"""Unit tests for RE-001-node115-lu-record-reset (packet #254).

Run from the worktree root: python3 -m unittest
tests.test_node115_lu_record_reset
"""
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKET = os.path.join(ROOT, "research", "work-items",
                      "RE-001-node115-lu-record-reset")
BINARY = os.path.join(ROOT, "artifacts", "node", "115", "hl-node")
FDE_START, FDE_END = 0x63bf7F0, 0x63bf83D


def off_text(va):
    return va - 0x1000


def load_records():
    with open(os.path.join(PACKET, "records.json")) as f:
        return json.load(f)


def load_binary():
    with open(BINARY, "rb") as f:
        return f.read()


class TestRecordReset(unittest.TestCase):
    def test_verifier_exit_0(self):
        r = subprocess.run(
            ["python3", os.path.join(ROOT, "tools",
                                     "node115_lu_record_reset.py")],
            capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout[-2000:])

    def test_prior_search_extent_and_real_overlap_without_private_workspace(self):
        script = """import os, runpy, sys
from unittest.mock import patch
sys.path.insert(0, os.path.dirname(sys.argv[1]))
import node115_prior_corpus as corpus
original_paths = corpus.paths
def with_extra(root, pattern="*/records.json"):
    return original_paths(root, pattern) + [sys.argv[2]]
with patch.object(corpus, "paths", side_effect=with_extra), patch(
        "os.listdir", side_effect=FileNotFoundError("private workspace absent")):
    runpy.run_path(sys.argv[1], run_name="__main__")
"""
        census = {"displacement_census": {"range": ["0x5c00000", "0x6400000"]}}
        # The reset routine's own 40-byte .eh_frame record also
        # describes a genuine overlapping claim when reported by a peer.
        frame = load_binary()[0x1037BA8:0x1037BD0]
        native = {"start": hex(FDE_START), "end": hex(FDE_END),
                  "fde": ["0x1037ba8", frame.hex()]}
        cases = [(census, True),
                 ({**census, "function": {"range": [hex(FDE_START), hex(FDE_END)]}}, False),
                 ({"fde": [hex(FDE_START), hex(FDE_END)]}, False),
                 ({"rows": [native]}, False)]
        with tempfile.TemporaryDirectory() as directory:
            # A distinct packet whose name begins with the local slug
            # must still participate in the overlap check.
            neighbour = os.path.join(directory, "RE-001-node115-lu-record-reset-peer")
            os.mkdir(neighbour)
            extra = os.path.join(neighbour, "records.json")
            for record, expected_success in cases:
                with self.subTest(expected_success=expected_success):
                    with open(extra, "w") as output:
                        json.dump(record, output)
                    result = subprocess.run(
                        [sys.executable, "-c", script,
                         os.path.join(ROOT, "tools", "node115_lu_record_reset.py"), extra],
                        capture_output=True, text=True)
                    self.assertIn("PRIOR_CORPUS", result.stdout)
                    if expected_success:
                        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                    else:
                        self.assertNotEqual(result.returncode, 0)
                        self.assertIn("FAIL: no neighbour overlap", result.stdout)

    def test_neighbour_frame_bytes_are_not_endpoints(self):
        sys.path.insert(0, os.path.join(ROOT, "tools"))
        try:
            from node115_lu_record_reset import _ranges_from
        finally:
            sys.path.pop(0)
        data = load_binary()
        # RE-010-node115-i3924-pair-b records store the .eh_frame
        # record VA and raw bytes beside the claimed code extent.
        raw = data[0x1353710:0x1353764]
        row = {"start": "0x54a2f90", "end": "0x54a39f8",
               "fde": ["0x1353710", raw.hex()]}
        ranges = []
        _ranges_from({"rows": [row]}, ranges, data=data)
        self.assertEqual(ranges, [(0x54A2F90, 0x54A39F8)])
        wrong = raw[:-1] + bytes([raw[-1] ^ 1])
        with self.assertRaisesRegex(ValueError, "differs from .eh_frame"):
            _ranges_from({**row, "fde": ["0x1353710", wrong.hex()]}, [], data=data)
        with self.assertRaisesRegex(ValueError, "declared code range"):
            _ranges_from({**row, "end": hex(FDE_END)}, [], data=data)

    def test_manifest_ok(self):
        manifest = os.path.join(PACKET, "MANIFEST.sha256")
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-lu-record-reset/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['../../../tests/test_node115_lu_record_reset.py', '../../../tests/test_node115_lu_record_reset_identity.py', '../../../tools/node115_lu_record_reset.py', 'EVIDENCE.md', 'README.md', 'records.json', 'wk_copy.hex', 'wk_copy.objdump.txt', 'wk_entry.hex', 'wk_entry.objdump.txt', 'wk_tail.hex', 'wk_tail.objdump.txt', 'wk_zero.hex', 'wk_zero.objdump.txt'])
        entries = []
        with open(manifest) as f:
            for line in f:
                if line.strip():
                    digest, rel = line.split()
                    entries.append((digest, rel))
        self.assertEqual(len(entries), 14)
        for digest, rel in entries:
            p = os.path.normpath(os.path.join(PACKET, rel))
            with open(p, "rb") as f:
                self.assertEqual(hashlib.sha256(f.read()).hexdigest(), digest,
                                 rel)

    def test_exhibit_bytes_match_binary(self):
        data = load_binary()
        records = load_records()
        for name, ex in records["exhibits"].items():
            start = int(ex["range"][0], 16)
            end = int(ex["range"][1], 16)
            with open(os.path.join(PACKET, name + ".hex")) as f:
                hexs = "".join(f.read().split())
            self.assertEqual(bytes.fromhex(hexs),
                             data[off_text(start):off_text(end)], name)
            self.assertEqual(len(bytes.fromhex(hexs)), ex["bytes"], name)

    def test_objdump_regeneration(self):
        records = load_records()
        for name, ex in records["exhibits"].items():
            start = int(ex["range"][0], 16)
            end = int(ex["range"][1], 16)
            out = subprocess.run(
                ["objdump", "-d", "--start-address=" + hex(start),
                 "--stop-address=" + hex(end), BINARY],
                capture_output=True, text=True).stdout
            lines = out.splitlines()
            idx = next(i for i, l in enumerate(lines)
                       if re.match(r"^[0-9a-f]+ <.*>:$", l))
            regen = "\n".join(l.lstrip() for l in lines[idx + 1:]
                               if l.strip()) + "\n"
            with open(os.path.join(PACKET, name + ".objdump.txt")) as f:
                self.assertEqual(regen, f.read(), name)

    def test_strict_counts(self):
        records = load_records()
        total = 0
        for name, ex in records["exhibits"].items():
            with open(os.path.join(PACKET, name + ".objdump.txt")) as f:
                lines = f.read().splitlines()
            strict = sum(1 for l in lines
                         if re.match(r"^[0-9a-f]+:\t[0-9a-f ]+\t\S", l))
            self.assertEqual(strict, ex["strict"], name)
            total += strict
        self.assertEqual(total, 22)

    def test_fde_bounds_padding_ret(self):
        data = load_binary()
        self.assertEqual(FDE_END - FDE_START, 77)
        self.assertEqual(data[off_text(FDE_START):off_text(FDE_START) + 4],
                         bytes.fromhex("f30f1efa"))
        self.assertEqual(data[off_text(0x63BF7EE):off_text(FDE_START)],
                         b"\xcc\xcc")
        self.assertEqual(data[off_text(FDE_END):off_text(0x63BF840)],
                         b"\xcc\xcc\xcc")
        self.assertEqual(data[off_text(0x63BF83C)], 0xC3)

    def test_copy_call_rel32s(self):
        data = load_binary()
        for site in (0x63BF81E, 0x63BF829):
            o = off_text(site)
            rel = struct.unpack_from("<i", data, o + 1)[0]
            self.assertEqual(data[o], 0xE8)
            self.assertEqual(site + 5 + rel, 0x63BFBF0)

    def test_zero_constant_and_tag_clobber(self):
        data = load_binary()
        self.assertEqual(data[0xB9E830:0xB9E838], b"\x00" * 8)
        entry = data[off_text(FDE_START):off_text(0x63BF800)]
        self.assertEqual(entry,
                         bytes.fromhex("f30f1efa55660fefc0488d2d30f07dfa"))
        # First write to rdi is the lea at 0x63bf800; nothing before it
        # reads rdi (endbr64, push, pxor, lea rbp only).

    def test_census_sites_inside_caller_fde(self):
        data = load_binary()
        records = load_records()
        sites = records["census"]["sites"]
        self.assertEqual(len(sites), 18)
        for s in sites:
            site = int(s, 16)
            self.assertTrue(0x63A5BF0 <= site < 0x63A6470, s)
            o = off_text(site)
            rel = struct.unpack_from("<i", data, o + 1)[0]
            self.assertEqual(data[o], 0xE8, s)
            self.assertEqual(site + 5 + rel, FDE_START, s)

    def test_tamper_control(self):
        data = load_binary()
        records = load_records()
        ex = records["exhibits"]["wk_zero"]
        start = int(ex["range"][0], 16)
        end = int(ex["range"][1], 16)
        with open(os.path.join(PACKET, "wk_zero.hex")) as f:
            raw = bytes.fromhex("".join(f.read().split()))
        self.assertEqual(raw, data[off_text(start):off_text(end)])
        with tempfile.TemporaryDirectory() as tmp:
            bad = bytearray(raw)
            bad[0] ^= 0xFF
            p = os.path.join(tmp, "wk_zero.hex")
            with open(p, "wb") as f:
                f.write(bad)
            with open(p, "rb") as f:
                tampered = f.read()
            self.assertNotEqual(tampered, data[off_text(start):off_text(end)])
        # Original file untouched.
        with open(os.path.join(PACKET, "wk_zero.hex")) as f:
            self.assertEqual(bytes.fromhex("".join(f.read().split())), raw)


if __name__ == "__main__":
    unittest.main()
