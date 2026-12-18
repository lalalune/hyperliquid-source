import hashlib, json, subprocess, sys, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-007-node115-dex-registry-batch9-placeholder-bytes"


class DexRegistryBatch9PlaceholderBytes115Test(unittest.TestCase):
    def test_manifest(self):
        lines = [l.split(None, 1) for l in (PKT / "MANIFEST.sha256").read_text().splitlines() if l.strip()]
        for digest, rel in lines:
            self.assertEqual(hashlib.sha256((PKT / rel).read_bytes()).hexdigest(), digest, rel)
        self.assertGreaterEqual(len(lines), 4)

    def test_sums(self):
        doc = json.loads((PKT / "result.json").read_text())
        for k in ("all", "dex_registry_first_party"):
            r = doc[k]
            self.assertEqual(r["raw_equal_bytes"] - r["placeholder_equal_bytes"], r["equal_non_relocation_bytes"])
            self.assertLessEqual(r["placeholder_equal_bytes"], r["relocation_bytes"])

    def test_measure(self):
        p = subprocess.run([sys.executable, "-B", str(PKT / "measure.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout[-800:])
        self.assertIn("PASS", p.stdout)


if __name__ == "__main__":
    unittest.main()
