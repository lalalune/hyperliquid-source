import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-004-i3912-perp-asset-rows-drop"
TARGET = ROOT / "artifacts/node/115/hl-node"
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry  # noqa: E402


class PerpAssetRowsDropTests(unittest.TestCase):
    def test_manifest(self):
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'README.md', 'bodies.bin', 'offline.log', 'rebuild.py', 'records.json'})
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)

    def test_window_belongs_to_assets(self):
        rows = [w for w in load_registry(ROOT)["windows"] if w["target"] == "node115" and w["start"] == 0x485A190]
        self.assertEqual([(w["component"], w["end"]) for w in rows], [("assets", 0x485A241)])

    @unittest.skipUnless(TARGET.exists(), "target binary not present")
    def test_drop_and_callers(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "rebuild.py"), "--check"],
                             capture_output=True, text=True, check=True).stdout
        self.assertIn("CALLER OK: 0x4be2cc0 calls 0x4a34f10", out)
        self.assertIn("OK 0x485a190 177 B, 161/161 non-relocation bytes equal", out)

    def test_other_rows_differ(self):
        log = (PACKET / "offline.log").read_text()
        self.assertIn("NEGATIVE drop for rows of SubAccount vs 0x485a190: 177 B (target 177 B), 2 non-relocation", log)


if __name__ == "__main__":
    unittest.main()
