"""Offline recheck and corruption controls for RE-002-i11389-p18-json-i32-writer."""
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11389-p18-json-i32-writer"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
import verify_packets  # noqa: E402


class JsonI32WriterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("json_i32_census", PACKET / "census.py")
        cls.census = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.census)
        cls.doc = json.loads((PACKET / "census.json").read_text())
        cls.bodies = (PACKET / "bodies.bin").read_bytes()
        cls.node = cls.census.Node()

    def test_records_and_manifest(self):
        self.census.verify()
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i11389-p18-json-i32-writer/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'census.json', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'offline.log'])
        for digest, rel in verify_packets.parse_manifest(PACKET / "MANIFEST.sha256"):
            self.assertEqual(self.census.sha((PACKET / rel).read_bytes()), digest, rel)

    def test_extent_and_callees(self):
        self.assertEqual([(r["start"], r["bytes"]) for r in self.doc["records"]], [(0x4670E90, 454)])
        code = self.node.code(0x4670E90, 0x4671056)
        self.assertEqual(code[16:21], bytes.fromhex("f7d80f48c6"))
        rows = {c["destination"]: c["body"] for c in self.doc["records"][0]["calls"]}
        self.assertEqual(rows, {0x43BD910: "equal outside relocations"})

    def test_label_and_tags(self):
        w, = self.census.build_delta(self.doc["records"], "x", "y")["windows"]
        self.assertEqual((w["component"], w["dependency"], w["dependency_identity"]),
                         ("foundation", "vendored-crates", "vendored-crates:serde_json"))
        self.assertIn("stand-in", w["label"])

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
