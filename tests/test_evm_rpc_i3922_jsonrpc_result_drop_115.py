# Targeted tests for RE-011-i3922-jsonrpc-result-drop (Refs 3922). MIT.
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = REPO_ROOT / "research" / "work-items" / "RE-011-i3922-jsonrpc-result-drop"

sys.path.insert(0, str(REPO_ROOT / "tools"))
from verify_packets import parse_manifest  # noqa: E402


class TestEvmRpcI3922JsonRpcResultDrop115(unittest.TestCase):
    def test_manifest_hashes(self):
        entries = parse_manifest(PACKET_DIR / "MANIFEST.sha256")
        self.assertGreaterEqual(len(entries), 10)
        for want, rel in entries:
            self.assertEqual(hashlib.sha256((PACKET_DIR / rel).read_bytes()).hexdigest(), want, rel)

    def test_self_test(self):
        res = subprocess.run([sys.executable, str(PACKET_DIR / "verify.py"), "--self-test"],
                             capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("1/1 windows relocation-qualified, 196 B, raw_equal 172, relocation bytes 28", res.stdout)
        self.assertIn("untagged enum JsonRpcResult (61 B) at 0x480c41", res.stdout)

    def test_registry_entry(self):
        shard = json.loads((REPO_ROOT / "research" / "byte-windows" / "fp-evm-rpc.json").read_text(encoding="utf-8"))
        rec = json.loads((PACKET_DIR / "records.json").read_text(encoding="utf-8"))
        hits = [w for w in shard["windows"] if w["start"] == 0x174D1D0]
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["end"], 0x174D294)
        self.assertEqual(hits[0]["component"], "evm-rpc")
        self.assertEqual(hits[0]["relocations"]["pointer"], ["records", 0, "relocations"])
        self.assertEqual(rec["summary"]["total_bytes"], 196)
        self.assertFalse([w for w in shard["windows"] if w["start"] in (0x174DF60, 0x174E3C0)])

    def test_offline_log_records_rebuild_variants_and_near_miss(self):
        log = (PACKET_DIR / "offline.log").read_text(encoding="utf-8")
        self.assertIn("PASS (REBUILD): 1 window bodies", log)
        self.assertIn("variant final           0x174d1d0:196B=ok near 0x174e3c0:385B!=417B", log)
        self.assertIn("variant no_io_user      0x174d1d0:366B!=196B", log)
        self.assertIn("variant no_extra_users  0x174d1d0:705B!=196B", log)
        self.assertIn("variant indexmap_2_14_2 0x174d1d0:196B=ok near 0x174e3c0:417B raw_equal 164 (not qualified)", log)
        self.assertIn("z_vendor/hashbrown-0.15.2/src/raw/mod.rs:169:43", log)
        self.assertIn("0x174e3c0: no registered window", log)


if __name__ == "__main__":
    unittest.main()
