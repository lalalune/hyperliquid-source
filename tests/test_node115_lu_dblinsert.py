#!/usr/bin/env python3
"""Unit tests for RE-001-node115-lu-dblinsert.

Stdlib unittest only (pytest is not installed in this environment).
All checks are read-only against the node #115 binary; nothing executes.
"""

import hashlib
import json
import os
import re
import subprocess
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
PACKET = os.path.join(HERE, "..", "research", "work-items",
                      "RE-001-node115-lu-dblinsert")
BIN = os.path.join(HERE, "..", "artifacts", "node", "115", "hl-node")
TOOL = os.path.join(HERE, "..", "tools", "node115_lu_dblinsert.py")

EXPECT_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EXPECT_SIZE = 105896032


def read_binary():
    with open(BIN, "rb") as f:
        return f.read()


def strict_count(path):
    n = 0
    with open(path) as f:
        for line in f:
            m = re.match(r"\s*[0-9a-f]+:\t[0-9a-f ]+?\t(.*)$", line)
            if m and m.group(1).strip():
                n += 1
    return n


class DblInsertTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = read_binary()
        with open(os.path.join(PACKET, "records.json")) as f:
            cls.rec = json.load(f)

    def test_binary_sha_and_size(self):
        self.assertEqual(len(self.data), EXPECT_SIZE)
        self.assertEqual(hashlib.sha256(self.data).hexdigest(), EXPECT_SHA)

    def test_verifier_exit_zero(self):
        r = subprocess.run(["python3", TOOL], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("all checks passed", r.stdout)

    def test_exhibits_regenerate(self):
        for name, ex in self.rec["exhibits"].items():
            start = int(ex["range"][0], 16)
            end = int(ex["range"][1], 16)
            with open(os.path.join(PACKET, name + ".hex")) as f:
                claimed = bytes.fromhex("".join(f.read().split()))
            self.assertEqual(len(claimed), end - start)
            self.assertEqual(claimed,
                             self.data[start - 0x1000:start - 0x1000 + len(claimed)])

    def test_tamper_control(self):
        with open(os.path.join(PACKET, "di_entry.hex")) as f:
            claimed = bytes.fromhex("".join(f.read().split()))
        tampered = bytes([claimed[0] ^ 0xFF]) + claimed[1:]
        self.assertNotEqual(
            tampered, self.data[0x6363660 - 0x1000:0x6363660 - 0x1000 + len(claimed)])

    def test_strict_counts(self):
        for name, ex in self.rec["exhibits"].items():
            self.assertEqual(
                strict_count(os.path.join(PACKET, name + ".objdump.txt")),
                ex["strict"], name)

    def test_key_bytes(self):
        def at(va, n):
            return self.data[va - 0x1000:va - 0x1000 + n]
        self.assertEqual(at(0x6363660, 4), bytes.fromhex("f30f1efa"))
        self.assertEqual(at(0x636370D, 5), bytes.fromhex("e8be890400"))
        self.assertEqual(at(0x63637C7, 5), bytes.fromhex("e804890400"))
        self.assertEqual(at(0x6363720, 1), b"\xc3")
        self.assertEqual(at(0x636379D, 1), b"\xc3")

    def test_fde_bounds(self):
        fde = self.rec["dblinsert_fde"]
        self.assertEqual(fde["start"], "0x6363660")
        self.assertEqual(fde["end"], "0x63637e2")
        self.assertEqual(fde["size_bytes"], 386)

    def test_census_spot(self):
        self.assertEqual(self.rec["census"]["dblinsert_e8_count"], 6)
        self.assertEqual(self.rec["census"]["dblinsert_e9"], [])
        self.assertEqual(self.rec["census"]["dblinsert_got"], [])

    def test_manifest_coverage(self):
        n = 0
        with open(os.path.join(PACKET, "MANIFEST.sha256")) as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                digest, _, path = line.partition("  ")
                full = os.path.normpath(os.path.join(PACKET, path))
                with open(full, "rb") as fh:
                    self.assertEqual(hashlib.sha256(fh.read()).hexdigest(), digest)
                n += 1
        self.assertEqual(n, 16)
        with open(os.path.join(PACKET, "MANIFEST.sha256")) as f:
            self.assertEqual({line.strip().partition("  ")[2] for line in f if line.strip()}, {'README.md', 'EVIDENCE.md', 'records.json', 'di_entry.hex', 'di_entry.objdump.txt', 'di_cmp.hex', 'di_cmp.objdump.txt', 'di_insert.hex', 'di_insert.objdump.txt', 'di_evict.hex', 'di_evict.objdump.txt', 'di_call2.hex', 'di_call2.objdump.txt', '../../../tools/node115_lu_dblinsert.py', '../../../tests/test_node115_lu_dblinsert.py', '../../../tests/test_node115_lu_dblinsert_identity.py'})



import unittest as _ut
import importlib.util as _ilu
from pathlib import Path as _Path
_spec = _ilu.spec_from_file_location("node115_lu_dblinsert", _Path(__file__).resolve().parents[1] / "tools" / "node115_lu_dblinsert.py")
TOOL_MOD = _ilu.module_from_spec(_spec)
_spec.loader.exec_module(TOOL_MOD)


class FailExactTests(_ut.TestCase):
    def test_fail_exact_str_message(self):
        for message in (123, None, b"x", ["x"]):
            with self.assertRaisesRegex(ValueError, "exact str message"):
                TOOL_MOD.fail(message)
        with self.assertRaises(SystemExit):
            TOOL_MOD.fail("checked fact")

if __name__ == "__main__":
    unittest.main()
