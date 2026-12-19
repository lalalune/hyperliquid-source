import hashlib, json, subprocess, sys, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-007-node115-dex-registry-outcome-owners"


class DexRegistryOutcomeOwners115Test(unittest.TestCase):
    def test_manifest(self):
        lines = [l.split(None, 1) for l in (PKT / "MANIFEST.sha256").read_text().splitlines() if l.strip()]
        for digest, rel in lines:
            self.assertEqual(hashlib.sha256((PKT / rel).read_bytes()).hexdigest(), digest, rel)
        self.assertEqual({rel for _, rel in lines}, {"README.md", "decisions.json", "offline.log", "verify.py"})

    def test_moves_registered(self):
        rows = json.loads((PKT / "decisions.json").read_text())["rows"]
        want = {r["id"]: r["owner"] for r in rows if r["decision"] == "move"}
        self.assertEqual(len(want), 64)
        seen = {}
        for fn in (ROOT / "research/byte-windows").glob("*.json"):
            for w in json.loads(fn.read_text()).get("windows", []):
                if w["id"] in want:
                    seen[w["id"]] = w["component"]
                    self.assertNotIn("dex_registry", w["label"])
        self.assertEqual(seen, want)

    def test_verify(self):
        p = subprocess.run([sys.executable, "-B", str(PKT / "verify.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout[-800:])
        self.assertIn("RESULT PASS", p.stdout)


if __name__ == "__main__":
    unittest.main()
