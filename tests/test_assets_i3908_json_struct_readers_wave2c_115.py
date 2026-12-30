import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-004-i3908-assets-json-struct-readers-wave2c"


class TestAssetsJsonStructReadersWave2c115(unittest.TestCase):
    def test_manifest_and_zero_registry(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-004-i3908-assets-json-struct-readers-wave2c/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['Cargo.lock', 'Cargo.toml', 'README.md', 'bodies.bin', 'offline.log', 'records.json', 'src/capture.rs', 'src/first.rs', 'src/main.rs', 'src/second.rs', 'src/stand_ins.rs', 'src/w2c.rs', 'verify.py'])
        manifest = (PKT / "MANIFEST.sha256").read_text().splitlines()
        self.assertGreaterEqual(len(manifest), 12)
        for line in manifest:
            digest, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PKT / rel).read_bytes()).hexdigest(), digest, rel)
        lock = (PKT / "Cargo.lock").read_text()
        self.assertNotIn("crates.io", lock)
        self.assertNotIn("registry+", lock)

    def test_verify_self_test(self) -> None:
        res = subprocess.run(
            [sys.executable, str(PKT / "verify.py"), "--self-test"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("OK: 2 #115 assets JSON struct decoders verified", res.stdout)
        self.assertIn("5/5 negative controls rejected", res.stdout)


if __name__ == "__main__":
    unittest.main()
