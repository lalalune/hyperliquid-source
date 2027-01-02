"""Registration and rebuild test for RE-011-i3917-bridge-open-vote-counts."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-i3917-bridge-open-vote-counts"


class BridgeOpenVoteCountsTests(unittest.TestCase):
    def test_rebuild(self) -> None:
        proc = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")],
                              cwd=ROOT, stdout=subprocess.PIPE, text=True, check=True)
        self.assertEqual(proc.stdout, (PACKET / "offline.log").read_text(encoding='utf-8'))

    def test_windows(self) -> None:
        records = {r["start"]: r for r in json.loads((PACKET / "records.json").read_text(encoding='utf-8'))["records"]}
        shard = json.loads((ROOT / "research/byte-windows/bridge-3917-dec24.json").read_text(encoding='utf-8'))
        rows = {w["start"]: w for w in shard["windows"] if w["start"] in records}
        self.assertEqual({at: (w["end"], w["component"]) for at, w in rows.items()}, {
            0x4352850: (0x4352BC9, "bridge"),
            0x4353290: (0x4353609, "bridge"),
            0x4353610: (0x4353989, "l1-shared"),
        })
        for at, row in rows.items():
            self.assertEqual(row["target_body_sha256"], records[at]["target_sha256"])


if __name__ == "__main__":
    unittest.main()
