"""Offline recheck and corruption controls for RE-002-p04-usdc-ntl-field-rmp."""
import importlib.util
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-p04-usdc-ntl-field-rmp"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
import verify_packets  # noqa: E402

EXTENTS = [(0x282EDC0, 197), (0x44F8980, 197), (0x5B6A670, 197)]
CALLERS = {0x282EDC0: 0x27500AE, 0x44F8980: 0x44818EA, 0x5B6A670: 0x5AEC6FE}
VALUE_WRITERS = {0x282EDC0: 0x25DE4B0, 0x44F8980: 0x46A6B50, 0x5B6A670: 0x50BEC50}


class UsdcNtlFieldTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("p04_usdc_ntl_field_census", PACKET / "census.py")
        cls.census = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.census)
        cls.doc = json.loads((PACKET / "census.json").read_text())
        cls.bodies = (PACKET / "bodies.bin").read_bytes()
        cls.node = cls.census.Node()

    def test_records_and_manifest(self):
        self.census.verify()
        self.assertEqual({rel for _, rel in verify_packets.parse_manifest(PACKET / "MANIFEST.sha256")}, {'README.md', 'bodies.bin', 'census.json', 'census.py', 'controls.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/filler.rs', 'harness/src/lib.rs', 'harness/src/main.rs', 'harness/src/scale.rs', 'harness/src/state.rs', 'licenses.json', 'offline.log'})
        for digest, rel in verify_packets.parse_manifest(PACKET / "MANIFEST.sha256"):
            self.assertEqual(self.census.sha((PACKET / rel).read_bytes()), digest, rel)

    def test_extents_keys_and_callers(self):
        self.assertEqual([(r["start"], r["bytes"]) for r in self.doc["records"]], EXTENTS)
        self.assertEqual(self.doc["unique_bodies"], 1)
        for start, size in EXTENTS:
            self.assertEqual(self.census.key_of(self.node, start, start + size), "usdc_ntl_scale")
            site = CALLERS[start]
            self.assertEqual(self.node.code(site, site + 1), b"\xe8")
            self.assertEqual(site + 5 + struct.unpack("<i", self.node.code(site + 1, site + 5))[0], start)

    def test_callees(self):
        for r in self.doc["records"]:
            rows = {c["destination"]: c["body"] for c in r["calls"]}
            self.assertEqual(rows[VALUE_WRITERS[r["start"]]], "different length")
            self.assertEqual(sorted(rows.values()), ["different length", "equal outside relocations"])

    def test_label_and_tags(self):
        windows = self.census.build_delta(self.doc["records"], "x", "y")["windows"]
        self.assertEqual(len(windows), 3)
        for w in windows:
            self.assertEqual((w["component"], w["dependency"], w["dependency_identity"]),
                             ("risk", "vendored-crates", "vendored-crates:rmp-serde"))
            self.assertIn("usdc_ntl_scale", w["label"])
            self.assertIn("unmodified", w["source_kind"])

    def test_changed_code_is_rejected(self):
        for r in self.doc["records"]:
            body = bytearray(self.bodies[r["source_offset"]:r["source_offset"] + r["bytes"]])
            target = self.node.code(r["start"], r["end"])
            self.assertTrue(byte_progress.compare(bytes(body), target, r["relocations"])["relocation_qualified"])
            covered = {i for x in r["relocations"] for i in range(x["offset"] - 4, x["offset"] + 4)}
            body[next(i for i in range(len(body)) if i not in covered)] ^= 1
            self.assertFalse(byte_progress.compare(bytes(body), target, r["relocations"])["relocation_qualified"])


if __name__ == "__main__":
    unittest.main()
