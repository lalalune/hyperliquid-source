"""Tests for RE-001-i11363-jemalloc-descriptors-register (#11363): 81 jemalloc .data.rel.ro windows."""
import hashlib
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i11363-jemalloc-descriptors-register"
SHARD = ROOT / "research/data-windows/dep-native-libraries-jemalloc-descriptors.json"
DATA_REG = ROOT / "research/data-windows.json"

sys.path.insert(0, str(PACKET))
import verify as jdesc_verify  # noqa: E402


class TestJemallocDescriptorsRegister115(unittest.TestCase):
    def test_verify_and_controls(self):
        target = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        compiled = (PACKET / "compiled.bin").read_bytes()
        doc = json.loads((PACKET / "records.json").read_text())
        s = jdesc_verify.verify_all(target, compiled, doc)
        self.assertEqual(s["objects"], 81)
        self.assertEqual(s["bytes"], 18736)
        self.assertEqual(s["relocations"], 939)
        self.assertEqual(len(jdesc_verify.run_controls(target, compiled, doc)), 3)

    def test_manifest_digests(self):
        manifest = PACKET / "MANIFEST.sha256"
        lines = [l.strip() for l in manifest.read_text().splitlines() if l.strip()]
        self.assertEqual(len(lines), 5)
        for line in lines:
            expected, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), expected)

    def test_shard_registered(self):
        reg = json.loads(DATA_REG.read_text())
        self.assertIn("research/data-windows/dep-native-libraries-jemalloc-descriptors.json", reg["shards"])
        for rel in (
            "research/work-items/RE-001-i11363-jemalloc-descriptors-register/compiled.bin",
            "research/work-items/RE-001-i11363-jemalloc-descriptors-register/records.json",
        ):
            self.assertEqual(hashlib.sha256((ROOT / rel).read_bytes()).hexdigest(), reg["evidence_sha256"][rel])
        shard = json.loads(SHARD.read_text())
        self.assertEqual(len(shard["data_windows"]), 81)
        self.assertEqual(sum(w["size"] for w in shard["data_windows"]), 18736)


if __name__ == "__main__":
    unittest.main()
