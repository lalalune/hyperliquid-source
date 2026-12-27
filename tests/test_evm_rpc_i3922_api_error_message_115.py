# Targeted tests for RE-011-i3922-api-error-message (Refs 3922).
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = REPO_ROOT / "research" / "work-items" / "RE-011-i3922-api-error-message"

sys.path.insert(0, str(REPO_ROOT / "tools"))
from verify_packets import parse_manifest  # noqa: E402


class TestEvmRpcI3922ApiErrorMessage115(unittest.TestCase):
    def test_manifest_hashes(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-i3922-api-error-message/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/mybin/Cargo.toml', 'harness/mybin/src/main.rs', 'harness/mylib/Cargo.toml', 'harness/mylib/src/lib.rs', 'offline.log', 'records.json', 'variants.py', 'verify.py'])
        entries = parse_manifest(PACKET_DIR / "MANIFEST.sha256")
        self.assertGreaterEqual(len(entries), 12)
        for want, rel in entries:
            self.assertEqual(hashlib.sha256((PACKET_DIR / rel).read_bytes()).hexdigest(), want, rel)

    def test_self_test(self):
        res = subprocess.run([sys.executable, str(PACKET_DIR / "verify.py"), "--self-test"],
                             capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("653 B, raw_equal 546, relocation bytes 108, 0 non-reloc diffs", res.stdout)
        self.assertIn("3/3 negative controls rejected", res.stdout)

    def test_registry_entry(self):
        shard = json.loads((REPO_ROOT / "research" / "byte-windows" / "fp-evm-rpc.json").read_text(encoding="utf-8"))
        hits = [w for w in shard["windows"] if w["start"] == 0x174C930]
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["end"], 0x174CBBD)
        self.assertEqual(hits[0]["component"], "evm-rpc")
        rec = json.loads((PACKET_DIR / "records.json").read_text(encoding="utf-8"))
        self.assertEqual(rec["summary"]["raw_equal_bytes"], 546)
        self.assertEqual(len(rec["records"][0]["relocations"]), 27)

    def test_offline_log_records_rebuild_and_negatives(self):
        log = (PACKET_DIR / "offline.log").read_text(encoding="utf-8")
        self.assertIn("PASS (REBUILD)", log)
        self.assertIn("variant no_move          638 B", log)
        self.assertIn("variant final            653 B (target 653 B) relocation_qualified=True", log)


if __name__ == "__main__":
    unittest.main()
