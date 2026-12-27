# Targeted tests for RE-011-i3922-jsonrpc-result-drop (Refs 3922). MIT.
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = REPO_ROOT / "research" / "work-items" / "RE-011-i3922-jsonrpc-result-drop"
STARTS = [0x174D1D0, 0x174E3C0]

sys.path.insert(0, str(REPO_ROOT / "tools"))
from verify_packets import parse_manifest  # noqa: E402


class TestEvmRpcI3922JsonRpcResultDrop115(unittest.TestCase):
    def test_manifest_hashes(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-i3922-jsonrpc-result-drop/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/alt/allocator_api2_0_2_21/Cargo.lock', 'harness/alt/allocator_api2_0_2_21/Cargo.toml', 'harness/alt/indexmap_2_14_2/Cargo.lock', 'harness/alt/indexmap_2_14_2/Cargo.toml', 'harness/alt/indexmap_2_7_1/Cargo.lock', 'harness/alt/indexmap_2_7_1/Cargo.toml', 'harness/src/main.rs', 'offline.log', 'panic_locations.py', 'records.json', 'variants.py', 'verify.py'])
        entries = parse_manifest(PACKET_DIR / "MANIFEST.sha256")
        self.assertGreaterEqual(len(entries), 14)
        for want, rel in entries:
            self.assertEqual(hashlib.sha256((PACKET_DIR / rel).read_bytes()).hexdigest(), want, rel)

    def test_self_test(self):
        res = subprocess.run([sys.executable, str(PACKET_DIR / "verify.py"), "--self-test"],
                             capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("2/2 windows relocation-qualified, 613 B, raw_equal 537, relocation bytes 80", res.stdout)
        self.assertIn("untagged enum JsonRpcResult (61 B) at 0x480c41", res.stdout)

    def test_registry_entries(self):
        shard = json.loads((REPO_ROOT / "research" / "byte-windows" / "fp-evm-rpc.json").read_text(encoding="utf-8"))
        rec = json.loads((PACKET_DIR / "records.json").read_text(encoding="utf-8"))
        for i, start in enumerate(STARTS):
            hits = [w for w in shard["windows"] if w["start"] == start]
            self.assertEqual(len(hits), 1, hex(start))
            self.assertEqual(hits[0]["end"], rec["records"][i]["end"])
            self.assertEqual(hits[0]["component"], "evm-rpc")
            w = hits[0]
            if w.get("relocations") is None:
                self.assertEqual(w["source"]["body_sha256"], w["target_body_sha256"])
                w = w["prior_candidate"]
            ref = w["relocations"]
            # A later packet may place the operands; its record must still describe this window.
            owner = json.loads((REPO_ROOT / ref["path"]).read_text(encoding="utf-8"))["records"][ref["pointer"][1]]
            self.assertEqual((owner["start"], owner["end"]), (start, rec["records"][i]["end"]))
            self.assertEqual(w["source"]["offset"], owner["source_offset"])
        self.assertEqual(rec["records"][0]["source_offset"], 0)
        self.assertEqual(rec["summary"]["total_bytes"], 613)
        self.assertFalse([w for w in shard["windows"] if w["start"] in (0x174DF60, 0x1726490, 0x1717E60)])

    def test_offline_log_records_rebuild_and_variants(self):
        log = (PACKET_DIR / "offline.log").read_text(encoding="utf-8")
        self.assertIn("PASS (REBUILD): 2 window bodies", log)
        self.assertIn("variant final                 0x174d1d0:196B=ok 0x174e3c0:417B=ok", log)
        self.assertIn("variant no_io_user            0x174d1d0:366B!=196B", log)
        self.assertIn("variant no_extra_users        0x174d1d0:737B!=196B", log)
        self.assertIn("variant indexmap_2_7_1        0x174d1d0:196B=ok 0x174e3c0:385B!=417B", log)
        self.assertIn("variant indexmap_2_14_2       0x174d1d0:196B=ok 0x174e3c0:417B raw_equal 164 (not qualified)", log)
        self.assertIn("variant allocator_api2_0_2_21 0x174d1d0:196B=ok 0x174e3c0:529B!=417B", log)
        self.assertIn("unclaimed 0x1726490:417B=ok", log)
        self.assertIn("z_vendor/hashbrown-0.15.2/src/raw/mod.rs:169:43", log)


if __name__ == "__main__":
    unittest.main()
