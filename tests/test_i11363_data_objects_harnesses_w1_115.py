import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11363-data-objects-harnesses-w1"


def load_verifier():
    spec = importlib.util.spec_from_file_location(
        "_i11363_data_objects_harnesses_w1_verify", PACKET / "verify.py"
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestI11363DataObjectsHarnessesW1(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.verifier = load_verifier()

    def test_verify_all_and_controls(self):
        summary = self.verifier.verify_all(run_controls=True)
        self.assertEqual(summary["windows"], 9290)
        self.assertEqual(summary["bytes"], 257347)
        self.assertEqual(summary["relocations"], 3788)
        self.assertEqual(summary["by_section_bytes"][".rodata"], 188117)
        self.assertEqual(summary["by_section_bytes"][".data.rel.ro"], 68888)
        self.assertEqual(summary["by_section_bytes"][".data"], 342)
        self.assertEqual(summary["controls_rejected"], 3)

    def test_manifest_sha256(self):
        manifest = PACKET / "MANIFEST.sha256"
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i11363-data-objects-harnesses-w1/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'objects.bin', 'offline.log', 'records.json', 'verify.py'])
        lines = [ln.strip() for ln in manifest.read_text().splitlines() if ln.strip()]
        self.assertGreaterEqual(len(lines), 5)
        for ln in lines:
            expected, rel = ln.split(None, 1)
            actual = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(actual, expected, f"MANIFEST mismatch for {rel}")

    def test_shard_registered(self):
        dw = json.loads((ROOT / "research/data-windows.json").read_text())
        self.assertIn("research/data-windows/i11363-data-objects-harnesses-w1.json", dw["shards"])


if __name__ == "__main__":
    unittest.main()
