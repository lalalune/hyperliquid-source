# Targeted tests for RE-011-i3922-jsonrpsee-methods-drop (Refs 3922). MIT.
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = REPO_ROOT / "research" / "work-items" / "RE-011-i3922-jsonrpsee-methods-drop"

sys.path.insert(0, str(REPO_ROOT / "tools"))
from verify_packets import parse_manifest  # noqa: E402


class TestEvmRpcI3922JsonrpseeMethodsDrop115(unittest.TestCase):
    def test_manifest_hashes(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-i3922-jsonrpsee-methods-drop/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/inner/Cargo.toml', 'harness/inner/src/lib.rs', 'harness/src/main.rs', 'offline.log', 'records.json', 'variants.py', 'verify.py'])
        entries = parse_manifest(PACKET_DIR / "MANIFEST.sha256")
        self.assertGreaterEqual(len(entries), 10)
        for want, rel in entries:
            self.assertEqual(hashlib.sha256((PACKET_DIR / rel).read_bytes()).hexdigest(), want, rel)

    def test_self_test(self):
        res = subprocess.run([sys.executable, str(PACKET_DIR / "verify.py"), "--self-test"],
                             capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("1/1 windows relocation-qualified, 126 B, raw_equal 94, relocation bytes 32", res.stdout)
        self.assertIn("registers eth_sendRawTransaction (22 B at 0x4806e7); chain 1/1", res.stdout)

    def test_not_double_registered(self):
        shard = json.loads((REPO_ROOT / "research" / "byte-windows" / "fp-evm-rpc.json").read_text(encoding="utf-8"))
        rec = json.loads((PACKET_DIR / "records.json").read_text(encoding="utf-8"))
        self.assertEqual(rec["summary"]["total_bytes"], 126)
        self.assertFalse([w for w in shard["windows"] if PACKET_DIR.name in w["evidence"] + w["source"]["path"]])
        log = (PACKET_DIR / "offline.log").read_text(encoding="utf-8")
        self.assertIn("node115-i3929-hse2-174ec20", log)

    def test_offline_log_records_rebuild_and_negatives(self):
        log = (PACKET_DIR / "offline.log").read_text(encoding="utf-8")
        self.assertIn("PASS (REBUILD): 1 window bodies", log)
        self.assertIn("variant final                 0x174ec20:126B=ok", log)
        self.assertIn("unmatched 0x17512c0:189B!=190B", log)
        self.assertIn("unmatched 0x16b4720:272B!=262B", log)
        self.assertIn("unmatched 0x16b3c40:220B!=221B", log)
        self.assertIn("0x64e21a0 8 0x16bc1a0", log)
        self.assertIn("eth_sendRawTransaction", log)


if __name__ == "__main__":
    unittest.main()
