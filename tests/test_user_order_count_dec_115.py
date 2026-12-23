import json
import subprocess
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research" / "work-items" / "RE-006-node115-user-order-count-dec"
BIN = REPO / "artifacts" / "node" / "115" / "hl-node"
SHARD = "orderbook-user-order-count-dec.json"


class TestUserOrderCountDec115(unittest.TestCase):
    def test_manifest_sha256(self) -> None:
        res = subprocess.run(["sha256sum", "-c", "MANIFEST.sha256"], cwd=PACKET,
                             capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)

    @unittest.skipUnless(BIN.exists(), "captured binary not present")
    def test_verify_static(self) -> None:
        res = subprocess.run([sys.executable, "-B", str(PACKET / "compare.py"), "--verify"], cwd=REPO,
                             capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
        self.assertIn("586 B, raw equal 524, masked 56, unmasked equal False, 12 unmasked bytes differ", res.stdout)
        self.assertIn("583 B, raw equal 521, masked 56, unmasked equal False, 12 unmasked bytes differ", res.stdout)
        self.assertIn(res.stdout, (PACKET / "offline.log").read_text())

    def test_log_records_object_and_control(self) -> None:
        log = (PACKET / "offline.log").read_text()
        self.assertEqual(log.count("equals rebuilt.bin and named relocations: True"), 4)
        self.assertIn("control Outer::note_a1: target 586 B, rebuilt sizes [1021]", log)

    def test_registered_windows(self) -> None:
        recs = json.loads((PACKET / "comparison.json").read_text())["records"]
        shard = json.loads((REPO / "research" / "byte-windows" / SHARD).read_text())
        self.assertEqual(len(shard["windows"]), 4)
        for rec, win in zip(recs, shard["windows"]):
            self.assertFalse(rec["unmasked_equal"])
            self.assertIn("unmatched same-extent candidate", win["label"])
            self.assertEqual((win["start"], win["end"], win["target_body_sha256"], win["component"]),
                             (rec["start"], rec["end"], rec["target_body_sha256"], "orderbook"))


if __name__ == "__main__":
    unittest.main()
