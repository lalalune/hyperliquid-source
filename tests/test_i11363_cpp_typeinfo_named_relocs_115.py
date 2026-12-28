"""Tests for RE-002-i11363-cpp-typeinfo-named-relocs (#11363): all 755 C++ RTTI/vtable/DW.ref objects with named R_X86_64_64 slots."""
import hashlib
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11363-cpp-typeinfo-named-relocs"
SHARD = ROOT / "research/data-windows/dep-native-libraries-cpp-typeinfo-named.json"
DATA_REG = ROOT / "research/data-windows.json"

_SPEC = importlib.util.spec_from_file_location("_i11363_cpp_named_verify", PACKET / "verify.py")
named_verify = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(named_verify)


class TestCppTypeinfoNamedRelocs115(unittest.TestCase):
    def test_verify_and_controls(self):
        target = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        compiled = (PACKET / "compiled.bin").read_bytes()
        doc = json.loads((PACKET / "records.json").read_text())
        s = named_verify.verify_all(target, compiled, doc)
        self.assertEqual(s["total_objects"], 755)
        self.assertEqual(s["total_bytes"], 22816)
        self.assertEqual(s["named_r_x86_64_64_slots"], 924)
        self.assertEqual(s["by_category"], {"type_info": 720, "vtable_kind1": 33, "dw_ref": 2})
        controls = named_verify.run_controls(target, compiled, doc)
        self.assertEqual(len(controls), 5)

    def test_manifest_digests(self):
        manifest = PACKET / "MANIFEST.sha256"
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i11363-cpp-typeinfo-named-relocs/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'compiled.bin', 'offline.log', 'records.json', 'verify.py'])
        self.assertTrue(manifest.is_file())
        lines = [l.strip() for l in manifest.read_text().splitlines() if l.strip()]
        self.assertGreaterEqual(len(lines), 5)
        for line in lines:
            expected, rel = line.split("  ", 1)
            actual = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(actual, expected, f"MANIFEST mismatch for {rel}")

    def test_data_window_shard_registered(self):
        reg = json.loads(DATA_REG.read_text())
        shard_rel = "research/data-windows/dep-native-libraries-cpp-typeinfo-named.json"
        self.assertIn(shard_rel, reg["shards"])
        for rel in (
            "research/work-items/RE-002-i11363-cpp-typeinfo-named-relocs/compiled.bin",
            "research/work-items/RE-002-i11363-cpp-typeinfo-named-relocs/records.json",
        ):
            self.assertIn(rel, reg["evidence_sha256"])
            self.assertEqual(
                hashlib.sha256((ROOT / rel).read_bytes()).hexdigest(),
                reg["evidence_sha256"][rel],
            )
        shard = json.loads(SHARD.read_text())
        wins = shard["data_windows"]
        self.assertEqual(len(wins), 755)
        self.assertEqual(sum(w["size"] for w in wins), 22816)
        self.assertTrue(all(w["dependency"] == "native-libraries" and w["component"] == "foundation" for w in wins))


if __name__ == "__main__":
    unittest.main()
