"""Registration and rebuild tests for RE-011-i3917-bridge-settle-expired and its relocation packet."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-i3917-bridge-settle-expired"


class BridgeSettleExpiredTests(unittest.TestCase):
    def test_rebuild(self) -> None:
        proc = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")],
                              cwd=ROOT, stdout=subprocess.PIPE, text=True, check=True)
        self.assertEqual(proc.stdout, (PACKET / "offline.log").read_text())

    def test_window(self) -> None:
        record, = json.loads((PACKET / "records.json").read_text())["records"]
        shard = json.loads((ROOT / "research/byte-windows/bridge-3917-dec24.json").read_text())
        row, = [w for w in shard["windows"] if w["start"] == 0x2922B10]
        self.assertEqual((row["end"], row["component"]), (0x2923C2E, "bridge"))
        self.assertEqual(row["target_body_sha256"], record["target_sha256"])
        # The registered body is the filled one and equals the target.
        self.assertEqual(row["source"]["body_sha256"], record["target_sha256"])
        self.assertEqual(row["prior_candidate"]["source"]["body_sha256"], record["source_body_sha256"])

    def test_fields(self) -> None:
        subprocess.run([sys.executable, "-B", f"{PACKET}-relocations-final/rebuild.py", "--check"],
                       cwd=ROOT, stdout=subprocess.DEVNULL, check=True)


if __name__ == "__main__":
    unittest.main()
