import hashlib, json, subprocess, sys, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-007-node115-dex-registry-deployerstate-owner"
MOVED = {"node115-fp-dbg-w1-dex-registry-2773750", "node115-fp-dbg-w1-dex-registry-3c4d690",
         "node115-fp-dbg-w1-dex-registry-4d9c330", "node115-i3908-assets-json-w2a-1ecec00"}


class DexRegistryDeployerStateOwner115Test(unittest.TestCase):
    def test_manifest(self):
        lines = [l.split(None, 1) for l in (PKT / "MANIFEST.sha256").read_text().splitlines() if l.strip()]
        for digest, rel in lines:
            self.assertEqual(hashlib.sha256((PKT / rel).read_bytes()).hexdigest(), digest, rel)
        self.assertGreaterEqual(len(lines), 3)

    def test_windows_moved(self):
        seen = {}
        for fn in sorted((ROOT / "research/byte-windows").glob("*.json")):
            for r in json.loads(fn.read_text()).get("windows", []):
                if r["id"] in MOVED:
                    seen[r["id"]] = r["component"]
        self.assertEqual(seen, {k: "exchange" for k in MOVED})

    def test_verify(self):
        p = subprocess.run([sys.executable, "-B", str(PKT / "verify.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout[-800:])
        self.assertIn("RESULT PASS", p.stdout)


if __name__ == "__main__":
    unittest.main()
