# Targeted tests for RE-011-i3922-jsonrpc-result-deserialize (Refs 3922). MIT.
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = REPO_ROOT / "research" / "work-items" / "RE-011-i3922-jsonrpc-result-deserialize"
STARTS = [0x1751380, 0x16FDBA0, 0x16FDF90, 0x1703D20, 0x17048C0]
UNCLAIMED = [0x16FD260, 0x1700D90]

sys.path.insert(0, str(REPO_ROOT / "tools"))
from verify_packets import parse_manifest  # noqa: E402


class TestEvmRpcI3922JsonRpcResultDeserialize115(unittest.TestCase):
    def test_manifest_hashes(self):
        entries = parse_manifest(PACKET_DIR / "MANIFEST.sha256")
        self.assertGreaterEqual(len(entries), 9)
        for want, rel in entries:
            self.assertEqual(hashlib.sha256((PACKET_DIR / rel).read_bytes()).hexdigest(), want, rel)

    def test_self_test(self):
        res = subprocess.run([sys.executable, str(PACKET_DIR / "verify.py"), "--self-test"],
                             capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("5/5 windows relocation-qualified, 2933 B, raw_equal 2734, relocation bytes 216", res.stdout)
        self.assertIn("code at 0x16feb15, data at 0x16feb21", res.stdout)

    def test_registry_entries(self):
        shard = json.loads((REPO_ROOT / "research" / "byte-windows" / "fp-evm-rpc.json").read_text(encoding="utf-8"))
        rec = json.loads((PACKET_DIR / "records.json").read_text(encoding="utf-8"))
        for i, start in enumerate(STARTS):
            hits = [w for w in shard["windows"] if w["start"] == start]
            self.assertEqual(len(hits), 1, hex(start))
            self.assertEqual(hits[0]["end"], rec["records"][i]["end"])
            self.assertEqual(hits[0]["relocations"]["pointer"], ["records", i, "relocations"])
        self.assertEqual(rec["summary"]["total_bytes"], 2933)
        self.assertFalse([w for w in shard["windows"] if w["start"] in UNCLAIMED])

    def test_offline_log_records_rebuild_and_variants(self):
        log = (PACKET_DIR / "offline.log").read_text(encoding="utf-8")
        self.assertIn("PASS (REBUILD): 5 window bodies", log)
        self.assertIn("variant no_flatten      0x1751380:306B!=342B", log)
        self.assertIn("variant outer_id_value  0x1751380:342B=ok 0x16fdba0:994B=ok 0x16fdf90:1346B=ok 0x1703d20:196B=ok 0x17048c0:55B=ok", log)
        self.assertIn("unclaimed 0x16fd260 1607B relocation-qualified", log)
        self.assertIn("none of the seven starts is registered", log)


if __name__ == "__main__":
    unittest.main()
