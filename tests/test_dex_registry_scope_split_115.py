import hashlib, json, subprocess, sys, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-007-node115-dex-registry-scope-split"
CLOSURE = ROOT / "research/work-items/RE-007-node115-dex-registry-scope-closure/scope.json"


class DexRegistryScopeSplit115Test(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-007-node115-dex-registry-scope-split/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'offline.log', 'split.json', 'verify.py'])
        lines = [l.split(None, 1) for l in (PKT / "MANIFEST.sha256").read_text().splitlines() if l.strip()]
        for digest, rel in lines:
            self.assertEqual(hashlib.sha256((PKT / rel).read_bytes()).hexdigest(), digest, rel)
        self.assertGreaterEqual(len(lines), 4)

    def test_partition(self):
        doc = json.loads((PKT / "split.json").read_text())
        only = {r["start"] for r in json.loads(CLOSURE.read_text())["closure"] if r["registry_only"]}
        self.assertEqual({r["start"] for r in doc["rows"]}, only)
        s = doc["summary"]
        self.assertEqual(sum(v[0] for v in s.values()), len(only))
        lo = doc["closure_lower_bound"] + s["registry"][0]
        self.assertEqual(doc["total_function_windows_bounds"],
                         [lo, lo + s.get("registry-location", [0])[0] + s.get("undecided", [0])[0]])
        for r in doc["rows"]:
            if r["cls"] == "dependency":
                self.assertFalse(any(not (l.startswith("/") or "/rustc/" in l) for l in r["locations"]), hex(r["start"]))
                self.assertFalse(r["names"], hex(r["start"]))

    def test_verify(self):
        p = subprocess.run([sys.executable, "-B", str(PKT / "verify.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout[-800:])
        self.assertIn("PASS", p.stdout)


if __name__ == "__main__":
    unittest.main()
