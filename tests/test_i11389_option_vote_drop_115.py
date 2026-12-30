"""Offline recheck and corruption controls for RE-002-i11389-option-vote-drop."""
import importlib.util
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11389-option-vote-drop"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
import verify_packets  # noqa: E402


class OptionVoteDropTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("option_vote_drop_census", PACKET / "census.py")
        cls.census = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.census)
        cls.doc = json.loads((PACKET / "census.json").read_text())
        cls.bodies = (PACKET / "bodies.bin").read_bytes()
        cls.node = cls.census.Node()

    def test_records_and_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i11389-option-vote-drop/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'census.json', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'offline.log'])
        self.census.verify()
        for digest, rel in verify_packets.parse_manifest(PACKET / "MANIFEST.sha256"):
            self.assertEqual(self.census.sha((PACKET / rel).read_bytes()), digest, rel)

    def test_extent_and_vote_drop_callee(self):
        self.assertEqual([(r["start"], r["bytes"]) for r in self.doc["records"]], [(0x46E91D0, 20)])
        code = self.node.code(0x46E91D0, 0x46E91E4)
        self.assertEqual(code[:15], bytes.fromhex("48b814000000000000804839070f85"))
        self.assertEqual(0x46E91E3 + struct.unpack("<i", code[15:19])[0], 0x46EE610)
        rows = {c["destination"]: c["body"] for c in self.doc["records"][0]["calls"]}
        self.assertEqual(rows, {0x46EE610: "equal outside relocations"})

    def test_label_and_tags(self):
        w, = self.census.build_delta(self.doc["records"], "x", "y")["windows"]
        self.assertEqual((w["component"], w["dependency"], w["dependency_identity"]),
                         ("action-wire", "rust-core", "rust-core:drop_in_place"))
        self.assertIn("Option<ValidatorL1VoteAction>", w["label"])

    def test_changed_code_is_rejected(self):
        r = self.doc["records"][0]
        body = bytes(self.bodies[r["source_offset"]:r["source_offset"] + r["bytes"]])
        target = self.node.code(r["start"], r["end"])
        self.assertTrue(byte_progress.compare(body, target, r["relocations"])["relocation_qualified"])
        covered = {i for x in r["relocations"] for i in range(x["offset"], x["offset"] + 4)}
        for i in range(len(body)):
            if i in covered:
                continue
            bad = bytearray(body)
            bad[i] ^= 1
            self.assertFalse(byte_progress.compare(bytes(bad), target, r["relocations"])["relocation_qualified"], i)


if __name__ == "__main__":
    unittest.main()
