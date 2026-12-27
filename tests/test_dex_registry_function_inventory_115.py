import hashlib, json, subprocess, sys, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-007-node115-dex-registry-function-inventory"


class DexRegistryFunctionInventory115Test(unittest.TestCase):
    def test_manifest(self):
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PKT / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['README.md', 'inventory.json', 'offline.log', 'verify.py'])
        lines = [l.split(None, 1) for l in (PKT / "MANIFEST.sha256").read_text().splitlines() if l.strip()]
        for digest, rel in lines:
            self.assertEqual(hashlib.sha256((PKT / rel).read_bytes()).hexdigest(), digest, rel)
        self.assertGreaterEqual(len(lines), 4)

    def test_counts(self):
        doc = json.loads((PKT / "inventory.json").read_text())
        s = doc["summary"]
        rows = doc["rows"]
        self.assertEqual(len({r["start"] for r in rows}), len(rows))
        self.assertEqual(sum(v[0] for v in s["classes"].values()), len(rows))
        reg = sum(r["decision"] == "registered:dex-registry" for r in rows)
        reg_open = sum(r["decision"] == "registry" for r in rows)
        und = sum(r["decision"] == "undecided" for r in rows)
        self.assertEqual((s["registered_first_party"], s["open_registry"], s["undecided"]), (reg, reg_open, und))
        self.assertEqual(s["total_function_windows"], [reg + reg_open, reg + reg_open + und])
        for r in rows:
            self.assertLess(r["start"], r["end"])

    def test_verify(self):
        p = subprocess.run([sys.executable, "-B", str(PKT / "verify.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout[-800:])
        self.assertTrue("PASS" in p.stdout or "DRIFT" in p.stdout, p.stdout[-800:])


if __name__ == "__main__":
    unittest.main()
