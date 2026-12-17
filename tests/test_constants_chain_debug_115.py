"""Derived Debug of the Chain name enum at node 115 0x564d360 (issue 3909)."""

from __future__ import annotations

import importlib.util
import json
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-015-node115-chain-debug-564d360"
NODE = ROOT / "artifacts/node/115/hl-node"
sys.path.insert(0, str(ROOT / "tools"))

spec = importlib.util.spec_from_file_location("re015_chain_debug_verify", PACKET / "verify.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)

H2 = {
    0x15B0C60: ["InactiveStreamId", "UnexpectedFrameType", "PayloadTooBig"],
    0x16F6F60: ["InactiveStreamId", "UnexpectedFrameType", "PayloadTooBig"],
    0x2B406D0: ["InactiveStreamId", "UnexpectedFrameType", "PayloadTooBig"],
    0x16CA740: ["User", "Library", "Remote"],
    0x24E6CB0: ["User", "Library", "Remote"],
}


@unittest.skipUnless(NODE.exists(), "node 115 binary required")
class ChainDebug115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rec = json.loads((PACKET / "records.json").read_text())
        cls.ours = (PACKET / "ours.bin").read_bytes()
        cls.node = verify.Elf(NODE.read_bytes())
        from byte_progress import load_registry
        cls.reg = {}
        for w in load_registry(ROOT)["windows"]:
            if w.get("target") == "node115":
                cls.reg.setdefault(w["start"], []).append(w)

    def compute(self, ours):
        return verify.compute(self.rec["ours_symbol"], ours, self.rec["relocations"], {"names": self.rec["ours_names"]})

    def test_records_reproduce(self):
        self.assertEqual(self.compute(self.ours), self.rec)
        self.assertEqual((self.rec["bytes"], self.rec["raw_equal_bytes"]), (44, 37))
        self.assertEqual(self.rec["node_tables"]["names"], verify.NAMES)

    def test_control_flipped_byte_outside_relocations_fails(self):
        bad = bytearray(self.ours)
        bad[3] ^= 1
        with self.assertRaises(SystemExit):
            self.compute(bytes(bad))

    def test_registry(self):
        rows = self.reg[verify.START]
        self.assertEqual([(w["component"], w.get("dependency")) for w in rows], [("constants", None)])

    def test_h2_twins_print_h2_names(self):
        for va, names in H2.items():
            body = self.node.read(va, 44)
            lengths = va + 13 + struct.unpack_from("<i", body, 9)[0]
            pointers = va + 24 + struct.unpack_from("<i", body, 20)[0]
            got = []
            for i in range(3):
                n = struct.unpack("<Q", self.node.read(lengths + 8 * i, 8))[0]
                got.append(self.node.read(self.node.rel[pointers + 8 * i], n).decode())
            self.assertEqual(got, names, hex(va))
            for w in self.reg[va]:
                self.assertEqual(w["dependency"], "vendored-crates")
                self.assertNotIn("ErrorKind", w["label"])


if __name__ == "__main__":
    unittest.main()
