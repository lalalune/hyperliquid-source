import hashlib, json, subprocess, sys, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-007-node115-dex-registry-subdeployer-owners"


class DexRegistrySubdeployerOwners115Test(unittest.TestCase):
    def test_manifest(self):
        lines = [l.split(None, 1) for l in (PKT / "MANIFEST.sha256").read_text().splitlines() if l.strip()]
        for digest, rel in lines:
            self.assertEqual(hashlib.sha256((PKT / rel).read_bytes()).hexdigest(), digest, rel)
        self.assertEqual({rel for _, rel in lines}, {"README.md", "callers.py", "decisions.json", "negative.py", "offline.log", "verify.py"})
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-007-node115-dex-registry-subdeployer-owners/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'callers.py', 'decisions.json', 'negative.py', 'offline.log', 'verify.py'])

    def test_moves_registered(self):
        rows = json.loads((PKT / "decisions.json").read_text())["rows"]
        want = {r["id"]: r["owner"] for r in rows if r["decision"] == "move"}
        self.assertEqual(len(want), 17)
        self.assertEqual(sorted(want.values()).count("exchange"), 12)
        seen = {}
        for fn in (ROOT / "research/byte-windows").glob("*.json"):
            for w in json.loads(fn.read_text()).get("windows", []):
                if w["id"] in want:
                    seen[w["id"]] = w["component"]
                    self.assertTrue(w["label"].startswith(want[w["id"]] + " "), w["label"])
        self.assertEqual(seen, want)

    def test_verify(self):
        p = subprocess.run([sys.executable, "-B", str(PKT / "verify.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout[-800:])
        self.assertIn("RESULT PASS", p.stdout)


if __name__ == "__main__":
    unittest.main()
