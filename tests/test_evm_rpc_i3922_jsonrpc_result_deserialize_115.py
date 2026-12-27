# Targeted tests for RE-011-i3922-jsonrpc-result-deserialize (Refs 3922). MIT.
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = REPO_ROOT / "research" / "work-items" / "RE-011-i3922-jsonrpc-result-deserialize"
STARTS = [0x1751380, 0x16FDBA0, 0x16FDF90, 0x1703D20, 0x17048C0, 0x17044A0]
UNCLAIMED = [0x16FD260, 0x1700D90]

sys.path.insert(0, str(REPO_ROOT / "tools"))
from verify_packets import parse_manifest  # noqa: E402


class TestEvmRpcI3922JsonRpcResultDeserialize115(unittest.TestCase):
    def test_manifest_hashes(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-i3922-jsonrpc-result-deserialize/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'offline.log', 'records.json', 'variants.py', 'verify.py'])
        entries = parse_manifest(PACKET_DIR / "MANIFEST.sha256")
        self.assertGreaterEqual(len(entries), 9)
        for want, rel in entries:
            self.assertEqual(hashlib.sha256((PACKET_DIR / rel).read_bytes()).hexdigest(), want, rel)

    def test_self_test(self):
        res = subprocess.run([sys.executable, str(PACKET_DIR / "verify.py"), "--self-test"],
                             capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("6/6 windows relocation-qualified, 3350 B, raw_equal 3102, relocation bytes 268", res.stdout)
        self.assertIn("code at 0x16feb15, data at 0x16feb21", res.stdout)

    def test_registry_entries(self):
        shard = json.loads((REPO_ROOT / "research" / "byte-windows" / "fp-evm-rpc.json").read_text(encoding="utf-8"))
        rec = json.loads((PACKET_DIR / "records.json").read_text(encoding="utf-8"))
        for i, start in enumerate(STARTS):
            hits = [w for w in shard["windows"] if w["start"] == start]
            self.assertEqual(len(hits), 1, hex(start))
            self.assertEqual(hits[0]["end"], rec["records"][i]["end"])
            w = hits[0]
            if w.get("relocations") is None:
                self.assertEqual(w["source"]["body_sha256"], w["target_body_sha256"])
                w = w["prior_candidate"]
            ref = w["relocations"]
            # A later packet may place the operands; its record must still describe this window.
            owner = json.loads((REPO_ROOT / ref["path"]).read_text(encoding="utf-8"))["records"][ref["pointer"][1]]
            self.assertEqual((owner["start"], owner["end"]), (start, rec["records"][i]["end"]))
        self.assertEqual(rec["summary"]["total_bytes"], 3350)
        self.assertEqual(rec["records"][5]["source_offset"], 2933)
        self.assertFalse([w for w in shard["windows"] if w["start"] in UNCLAIMED])

    def test_offline_log_records_rebuild_and_variants(self):
        log = (PACKET_DIR / "offline.log").read_text(encoding="utf-8")
        self.assertIn("PASS (REBUILD): 6 window bodies", log)
        self.assertIn("variant no_flatten      0x1751380:306B!=342B", log)
        self.assertIn("variant outer_id_value  0x1751380:342B=ok 0x16fdba0:994B=ok 0x16fdf90:1346B=ok 0x1703d20:196B=ok 0x17048c0:55B=ok 0x17044a0:417B=ok", log)
        self.assertIn("unclaimed 0x16fd260 1607B relocation-qualified", log)
        self.assertNotIn("-16fd260", log)
        self.assertIn("node115-fp-i3922-jsonrpc-result-de-17044a0", log)


if __name__ == "__main__":
    unittest.main()
