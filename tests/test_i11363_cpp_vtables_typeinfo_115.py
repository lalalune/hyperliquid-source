"""Tests for RE-002-i11363-cpp-vtables-typeinfo (#11363): RocksDB/Snappy C++ vtables & type_info."""
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11363-cpp-vtables-typeinfo"
SHARD = ROOT / "research/data-windows/dep-native-libraries-cpp-vtables.json"
DATA_REG = ROOT / "research/data-windows.json"

_SPEC = importlib.util.spec_from_file_location("_i11363_cpp_vtables_verify", PACKET / "verify.py")
cpp_verify = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(cpp_verify)


class TestCppVtablesTypeinfo115(unittest.TestCase):
    def test_verify_and_controls(self):
        target = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        compiled = (PACKET / "compiled.bin").read_bytes()
        doc = json.loads((PACKET / "records.json").read_text())
        s = cpp_verify.verify_all(target, compiled, doc)
        self.assertEqual(s["vtables_registered"], 361)
        self.assertEqual(s["vtables_registered_bytes"], 49968)
        self.assertEqual(s["vtables_kind1"], 33)
        self.assertEqual(s["vtables_kind1_bytes"], 7592)
        self.assertEqual(s["typeinfos"], 720)
        self.assertEqual(s["typeinfos_bytes"], 15208)
        self.assertEqual(s["total_bytes"], 72768)
        self.assertEqual(s["text_slots_on_fde"], 6146)
        controls = cpp_verify.run_controls(target, compiled, doc)
        self.assertEqual(len(controls), 4)

    def test_manifest_digests(self):
        manifest = PACKET / "MANIFEST.sha256"
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i11363-cpp-vtables-typeinfo/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'compiled.bin', 'offline.log', 'records.json', 'verify.py'])
        self.assertTrue(manifest.is_file())
        lines = [l.strip() for l in manifest.read_text().splitlines() if l.strip()]
        self.assertGreaterEqual(len(lines), 5)
        for line in lines:
            expected, rel = line.split("  ", 1)
            actual = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(actual, expected, f"MANIFEST mismatch for {rel}")

    def test_data_window_shard_registered(self):
        reg = json.loads(DATA_REG.read_text())
        shard_rel = "research/data-windows/dep-native-libraries-cpp-vtables.json"
        self.assertIn(shard_rel, reg["shards"])
        for rel in (
            "research/work-items/RE-002-i11363-cpp-vtables-typeinfo/compiled.bin",
            "research/work-items/RE-002-i11363-cpp-vtables-typeinfo/records.json",
        ):
            self.assertIn(rel, reg["evidence_sha256"])
            self.assertEqual(
                hashlib.sha256((ROOT / rel).read_bytes()).hexdigest(),
                reg["evidence_sha256"][rel],
            )
        shard = json.loads(SHARD.read_text())
        wins = shard["data_windows"]
        self.assertEqual(len(wins), 361)
        self.assertEqual(sum(w["size"] for w in wins), 49968)
        self.assertTrue(all(w["section"] == ".data.rel.ro" and w["dependency"] == "native-libraries" for w in wins))


if __name__ == "__main__":
    unittest.main()
