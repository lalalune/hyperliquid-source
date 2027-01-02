import json
import subprocess
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET = REPO / "research" / "work-items" / "RE-006-node115-order-core-clone"
BIN = REPO / "artifacts" / "node" / "115" / "hl-node"
WID = "node115-orderbook-order-core-clone-2455120"


class TestOrderCoreClone115(unittest.TestCase):
    def test_manifest_sha256(self) -> None:
        res = subprocess.run(["sha256sum", "-c", "MANIFEST.sha256"], cwd=PACKET,
                             capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)

    @unittest.skipUnless(BIN.exists(), "captured binary not present")
    def test_verify_static(self) -> None:
        res = subprocess.run([sys.executable, "-B", str(PACKET / "match.py"), "--verify"], cwd=REPO,
                             capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
        self.assertIn("592 B, raw equal 560, masked 32, unmasked equal True, relocations bound 8/8", res.stdout)
        self.assertIn(res.stdout, (PACKET / "offline.log").read_text(encoding='utf-8'))

    def test_log_records_object_and_control(self) -> None:
        log = (PACKET / "offline.log").read_text(encoding='utf-8')
        self.assertIn("equals rebuilt.bin and named relocations: True", log)
        self.assertIn("control default: target 592 B, rebuilt sizes [592], match True", log)
        self.assertIn("control int-head: target 592 B, rebuilt sizes [566], match False", log)

    def test_registered_window(self) -> None:
        rec = json.loads((PACKET / "match.json").read_text(encoding='utf-8'))["records"][0]
        shard = json.loads((REPO / "research" / "byte-windows" / "orderbook-order-core-clone.json").read_text(encoding='utf-8'))
        wins = [w for w in shard["windows"] if w["id"] == WID]
        self.assertEqual(len(wins), 1)
        self.assertEqual((wins[0]["start"], wins[0]["end"], wins[0]["target_body_sha256"], wins[0]["component"]),
                         (0x2455120, 0x2455370, rec["target_body_sha256"], "orderbook"))


if __name__ == "__main__":
    unittest.main()
