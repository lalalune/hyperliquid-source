import hashlib, json, subprocess, sys, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-007-node115-dex-book-ctor-match"


class DexRegistryBookCtorMatch115Test(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-007-node115-dex-book-ctor-match/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'body.bin', 'check.py', 'controls.sh', 'extract.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'lsda.bin', 'offline.log', 'windows.json'])
        lines = [l.split(None, 1) for l in (PKT / "MANIFEST.sha256").read_text().splitlines() if l.strip()]
        for digest, rel in lines:
            self.assertEqual(hashlib.sha256((PKT / rel).read_bytes()).hexdigest(), digest, rel)
        names = {rel for _, rel in lines}
        for required in ("README.md", "body.bin", "lsda.bin", "windows.json", "check.py", "extract.py", "controls.sh", "offline.log"):
            self.assertIn(required, names)

    def test_check_reproduces_log(self):
        p = subprocess.run([sys.executable, "-B", str(PKT / "check.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr[-800:])
        log = (PKT / "offline.log").read_text().split("\n\n")[0].split("\n", 1)[1]
        self.assertEqual(p.stdout.strip(), log.strip())
        self.assertIn("window 0x38cca40 0x38ccc1d bytes=477", p.stdout)
        self.assertIn("window 0x23e6390 0x23e656d bytes=477", p.stdout)
        self.assertIn("non_relocation=434/434 relocation_qualified=True lsda=28/28 relocs_bound=10/10 bit_controls=434", p.stdout)

    def test_registered_windows(self):
        reg = json.loads((ROOT / "research/byte-windows.json").read_text())
        # Merge b15cf8d1ca took the packet's own shard out of the index; the rows are registered through this one.
        shard = "research/byte-windows/restored-index-rows-1226.json"
        self.assertIn(shard, reg["shards"])
        windows = json.loads((PKT / "windows.json").read_text())["windows"]
        registered = json.loads((ROOT / shard).read_text())["windows"]
        self.assertTrue(all(w in registered for w in windows))
        self.assertEqual(len(windows), 2)
        self.assertEqual([(w["start"], w["end"]) for w in windows], [(0x38cca40, 0x38ccc1d), (0x23e6390, 0x23e656d)])
        for w in windows:
            self.assertEqual(w["component"], "dex-registry")
            self.assertNotIn("dependency", w)
            self.assertNotIn("unmatched same-extent candidate", w["label"])


if __name__ == "__main__":
    unittest.main()
