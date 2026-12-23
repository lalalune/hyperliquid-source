import hashlib, json, subprocess, sys, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-007-node115-dex-book-ctor-same-extent"


class DexRegistryBookCtor115Test(unittest.TestCase):
    def test_manifest(self):
        lines = [l.split(None, 1) for l in (PKT / "MANIFEST.sha256").read_text().splitlines() if l.strip()]
        for digest, rel in lines:
            self.assertEqual(hashlib.sha256((PKT / rel).read_bytes()).hexdigest(), digest, rel)
        self.assertIn("windows.json", {rel for _, rel in lines})

    def test_check_reproduces_log(self):
        p = subprocess.run([sys.executable, "-B", str(PKT / "check.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr[-800:])
        log = (PKT / "offline.log").read_text().split("\n\n")[0].split("\n", 1)[1]
        self.assertEqual(p.stdout.strip(), log.strip())
        self.assertIn("equal_non_relocation_bytes 405", p.stdout)
        self.assertIn("relocation_qualified False", p.stdout)

    def test_registered_once_as_candidate(self):
        reg = json.loads((ROOT / "research/byte-windows.json").read_text())
        shard = str(PKT.relative_to(ROOT) / "windows.json")
        self.assertIn(shard, reg["shards"])
        self.assertNotIn("research/work-items/RE-007-node115-m-dex-registry-a/candidate.json", reg["shards"])
        w = json.loads((PKT / "windows.json").read_text())["windows"]
        self.assertEqual(len(w), 1)
        self.assertIn("unmatched same-extent candidate", w[0]["label"])
        self.assertEqual((w[0]["start"], w[0]["end"]), (0x38cca40, 0x38ccc1d))


if __name__ == "__main__":
    unittest.main()
