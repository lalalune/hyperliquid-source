import hashlib, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-007-node115-dex-registry-batch9-rebuild"


class DexRegistryBatch9Rebuild115Test(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-007-node115-dex-registry-batch9-rebuild/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'objects.sha256', 'offline.log', 'rebuild.sh'])
        lines = [l.split(None, 1) for l in (PKT / "MANIFEST.sha256").read_text().splitlines() if l.strip()]
        for digest, rel in lines:
            self.assertEqual(hashlib.sha256((PKT / rel).read_bytes()).hexdigest(), digest, rel)
        self.assertGreaterEqual(len(lines), 4)

    def test_log(self):
        log = (PKT / "offline.log").read_text()
        self.assertEqual(log.count("verified 253 windows 282826 bytes 265087 raw-equal"), 2)
        self.assertIn("objects identical across the two clean builds", log)
        objs = (PKT / "objects.sha256").read_text().split("\n")
        objs = [o for o in objs if o]
        self.assertEqual(len(objs), 16)
        for o in objs:
            self.assertIn(o, log)


if __name__ == "__main__":
    unittest.main()
