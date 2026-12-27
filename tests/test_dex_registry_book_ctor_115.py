import hashlib, json, subprocess, sys, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-007-node115-dex-book-ctor-same-extent"
MATCH_PKT = ROOT / "research/work-items/RE-007-node115-dex-book-ctor-match"


class DexRegistryBookCtor115Test(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-007-node115-dex-book-ctor-same-extent/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'body.bin', 'check.py', 'controls.sh', 'extract.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'offline.log', 'windows.json'])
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

    def test_superseded_candidate_preserved_in_prior_candidate(self):
        reg = json.loads((ROOT / "research/byte-windows.json").read_text())
        old_shard = str(PKT.relative_to(ROOT) / "windows.json")
        new_shard = "research/byte-windows/restored-index-rows-1226.json"  # the matching packet's rows, lost in merge b15cf8d1ca
        self.assertNotIn(old_shard, reg["shards"])
        self.assertIn(new_shard, reg["shards"])
        self.assertNotIn("research/work-items/RE-007-node115-m-dex-registry-a/candidate.json", reg["shards"])
        old_w = json.loads((PKT / "windows.json").read_text())["windows"]
        self.assertEqual(len(old_w), 1)
        self.assertIn("unmatched same-extent candidate", old_w[0]["label"])
        self.assertEqual((old_w[0]["start"], old_w[0]["end"]), (0x38cca40, 0x38ccc1d))
        new_w = json.loads((MATCH_PKT / "windows.json").read_text())["windows"]
        superseded = [w for w in new_w if w["start"] == 0x38cca40]
        self.assertEqual(len(superseded), 1)
        cur = superseded[0].get("prior_candidate")
        while cur and cur.get("id") != old_w[0]["id"] and "prior_candidate" in cur:
            cur = cur["prior_candidate"]
        self.assertEqual(cur, old_w[0])


if __name__ == "__main__":
    unittest.main()
