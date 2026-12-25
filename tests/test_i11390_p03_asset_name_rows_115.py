"""RE-012-node115-alloc-p03-asset-name-rows: saved body and registration against node #115 (0x2eeb760)."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACKET = ROOT / "research/work-items/RE-012-node115-alloc-p03-asset-name-rows"


class AssetNameRows(unittest.TestCase):
    def test_saved_body_matches_outside_relocations(self):
        p = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--check"], cwd=ROOT,
                           capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("check ok: 28 relocation fields, 0 other differences, caller 0x2f14e2e", p.stdout)

    def test_registered_window_is_the_packet_window(self):
        shard = json.loads((ROOT / "research/byte-windows/rust-alloc-p03-asset-name-rows.json").read_text())
        doc = json.loads((PACKET / "census.json").read_text())
        self.assertEqual([(w["start"], w["end"], w["component"]) for w in shard["windows"]],
                         [(w["start"], w["end"], w["component"]) for w in doc["windows"]])
        cur = shard["windows"][0]
        while cur["source"]["body_sha256"] != doc["windows"][0]["body_sha256"] and "prior_candidate" in cur:
            cur = cur["prior_candidate"]
        self.assertEqual(cur["source"]["body_sha256"], doc["windows"][0]["body_sha256"])


if __name__ == "__main__":
    unittest.main()
