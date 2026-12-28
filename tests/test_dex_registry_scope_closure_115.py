import hashlib, json, subprocess, sys, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-007-node115-dex-registry-scope-closure"


class DexRegistryScopeClosure115Test(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-007-node115-dex-registry-scope-closure/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'offline.log', 'scope.json', 'verify.py'])
        lines = [l.split(None, 1) for l in (PKT / "MANIFEST.sha256").read_text().splitlines() if l.strip()]
        for digest, rel in lines:
            self.assertEqual(hashlib.sha256((PKT / rel).read_bytes()).hexdigest(), digest, rel)
        self.assertGreaterEqual(len(lines), 4)

    def test_bounds(self):
        doc = json.loads((PKT / "scope.json").read_text())
        s = doc["summary"]
        only = [r for r in doc["closure"] if r["registry_only"]]
        self.assertEqual(s["owned"][0], len(doc["owned"]))
        self.assertEqual(s["closure_registry_only"][0], len(only))
        self.assertEqual(s["lower_bound"], len(doc["owned"]) + 1 + len(doc["codecs"]))
        self.assertEqual(s["upper_bound"], s["lower_bound"] + len(only))
        self.assertTrue(all(c["names"] for c in doc["codecs"]))
        self.assertTrue(set(doc["owned"]).isdisjoint(r["start"] for r in doc["closure"]))

    def test_verify(self):
        p = subprocess.run([sys.executable, "-B", str(PKT / "verify.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout[-800:])
        self.assertIn("PASS", p.stdout)


if __name__ == "__main__":
    unittest.main()
