"""Offline recheck and corruption controls for RE-002-i11389-usdc-ntl-scale-rmp."""
import importlib.util
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11389-usdc-ntl-scale-rmp"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
import verify_packets  # noqa: E402


class UsdcNtlScaleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("usdc_ntl_scale_census", PACKET / "census.py")
        cls.census = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.census)
        cls.doc = json.loads((PACKET / "census.json").read_text())
        cls.bodies = (PACKET / "bodies.bin").read_bytes()
        cls.node = cls.census.Node()

    def test_records_and_manifest(self):
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['README.md', 'bodies.bin', 'census.json', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'licenses.json', 'offline.log'])
        self.census.verify()
        for digest, rel in verify_packets.parse_manifest(PACKET / "MANIFEST.sha256"):
            self.assertEqual(self.census.sha((PACKET / rel).read_bytes()), digest, rel)

    def test_extent_key_and_caller(self):
        self.assertEqual([(r["start"], r["bytes"]) for r in self.doc["records"]], [(0x44F8610, 215)])
        self.assertEqual(self.census.key_of(self.node, 0x44F8610, 0x44F8610 + 215), "usdc_ntl_scale")
        site = 0x448204A
        self.assertEqual(self.node.code(site, site + 1), b"\xe8")
        self.assertEqual(site + 5 + struct.unpack("<i", self.node.code(site + 1, site + 5))[0], 0x44F8610)

    def test_callees(self):
        rows = {c["destination"]: c["body"] for c in self.doc["records"][0]["calls"]}
        self.assertEqual(rows[0x4199450], "equal outside relocations")
        self.assertNotIn("different bytes", rows.values())

    def test_label_and_tags(self):
        w, = self.census.build_delta(self.doc["records"], "x", "y")["windows"]
        self.assertEqual((w["component"], w["dependency"], w["dependency_identity"]),
                         ("risk", "vendored-crates", "vendored-crates:rmp-serde"))
        self.assertIn("usdc_ntl_scale", w["label"])
        self.assertIn("changed inline hints", w["source_kind"])

    def test_changed_code_is_rejected(self):
        r = self.doc["records"][0]
        body = bytearray(self.bodies[r["source_offset"]:r["source_offset"] + r["bytes"]])
        target = self.node.code(r["start"], r["end"])
        self.assertTrue(byte_progress.compare(bytes(body), target, r["relocations"])["relocation_qualified"])
        covered = {i for x in r["relocations"] for i in range(x["offset"] - 4, x["offset"] + 4)}
        body[next(i for i in range(len(body)) if i not in covered)] ^= 1
        self.assertFalse(byte_progress.compare(bytes(body), target, r["relocations"])["relocation_qualified"])


if __name__ == "__main__":
    unittest.main()
