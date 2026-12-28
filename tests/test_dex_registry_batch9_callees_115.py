import hashlib, json, subprocess, sys, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-007-node115-dex-registry-batch9-callees"


class DexRegistryBatch9Callees115Test(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-007-node115-dex-registry-batch9-callees/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'callees.json', 'offline.log', 'verify.py'])
        lines = [l.split(None, 1) for l in (PKT / "MANIFEST.sha256").read_text().splitlines() if l.strip()]
        for digest, rel in lines:
            self.assertEqual(hashlib.sha256((PKT / rel).read_bytes()).hexdigest(), digest, rel)
        self.assertGreaterEqual(len(lines), 4)

    def test_summary(self):
        doc = json.loads((PKT / "callees.json").read_text())
        s = doc["summary"]
        self.assertEqual(s["groups"], len(doc["groups"]))
        self.assertEqual(s["windows"], sum(len(g["copies"]) for g in doc["groups"]))
        self.assertEqual(sum(s["site_kinds"].values()), sum(g["sites"] * len(g["copies"]) for g in doc["groups"]))
        for g in doc["groups"]:
            self.assertEqual(g["copies"][0]["diffs"], [], g["symbol"])

    def test_verify(self):
        p = subprocess.run([sys.executable, "-B", str(PKT / "verify.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout[-800:])
        self.assertIn("PASS", p.stdout)


if __name__ == "__main__":
    unittest.main()
