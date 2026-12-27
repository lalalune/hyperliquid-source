"""Offline recheck and corruption controls for RE-002-i11389-p18-alloy-hex14."""
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11389-p18-alloy-hex14"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
import verify_packets  # noqa: E402


class AlloyHex14Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("alloy_hex14_census", PACKET / "census.py")
        cls.census = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.census)
        cls.doc = json.loads((PACKET / "census.json").read_text())
        cls.bodies = (PACKET / "bodies.bin").read_bytes()
        cls.node = cls.census.Node()

    def test_records_and_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i11389-p18-alloy-hex14/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'census.json', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/jem/Cargo.toml', 'harness/src/both.rs', 'harness/src/cases.rs', 'harness/src/decode.rs', 'harness/src/encode.rs', 'harness/src/lib.rs', 'harness/src/main.rs', 'harness/src/tail.rs', 'offline.log'])
        self.census.verify()
        for digest, rel in verify_packets.parse_manifest(PACKET / "MANIFEST.sha256"):
            self.assertEqual(self.census.sha((PACKET / rel).read_bytes()), digest, rel)

    def test_extents(self):
        self.assertEqual([(r["start"], r["bytes"]) for r in self.doc["records"]],
                         [(0x233B3D0, 307), (0x43CBED0, 307), (0x43CC5D0, 498), (0x5B6C640, 307)])
        self.assertEqual(self.node.code(0x43CC5D0 + 72, 0x43CC5D0 + 80), b"extraDat")

    def test_callees(self):
        rows = {r["start"]: {c["destination"]: c["body"] for c in r["calls"]} for r in self.doc["records"]}
        self.assertEqual(rows[0x43CC5D0][0x4592490], "equal outside relocations")
        self.assertEqual(rows[0x43CC5D0][0x41C6610], "equal outside relocations")
        self.assertEqual(rows[0x43CBED0][0x41C6110], "equal outside relocations")

    def test_labels_and_tags(self):
        for w in self.census.build_delta(self.doc["records"], "x", "y")["windows"]:
            self.assertEqual((w["component"], w["dependency"], w["dependency_identity"]),
                             ("foundation", "vendored-crates", "vendored-crates:rmp-serde"))
            self.assertIn("extraData" if w["start"] == 0x43CC5D0 else "Option<", w["label"])

    def test_changed_code_is_rejected(self):
        for r in self.doc["records"]:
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
