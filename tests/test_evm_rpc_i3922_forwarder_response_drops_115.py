# Targeted tests for RE-011-i3922-forwarder-response-drops (Refs 3922). MIT.
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = REPO_ROOT / "research" / "work-items" / "RE-011-i3922-forwarder-response-drops"
STARTS = [0x174D300, 0x174F040, 0x174E090, 0x174FE20, 0x174F360, 0x174D520, 0x174E620, 0x174E5D0, 0x174E670, 0x174DEF0, 0x174EFF0, 0x174DE10, 0x174D2A0, 0x174D8D0, 0x174F7F0]

sys.path.insert(0, str(REPO_ROOT / "tools"))
from verify_packets import parse_manifest  # noqa: E402


class TestEvmRpcI3922ForwarderResponseDrops115(unittest.TestCase):
    def test_manifest_hashes(self):
        entries = parse_manifest(PACKET_DIR / "MANIFEST.sha256")
        self.assertGreaterEqual(len(entries), 9)
        for want, rel in entries:
            self.assertEqual(hashlib.sha256((PACKET_DIR / rel).read_bytes()).hexdigest(), want, rel)

    def test_self_test(self):
        res = subprocess.run([sys.executable, str(PACKET_DIR / "verify.py"), "--self-test"],
                             capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("15/15 windows relocation-qualified, 2906 B, raw_equal 2465, relocation bytes 468", res.stdout)
        self.assertIn("caller chain: 2/2", res.stdout)

    def test_registry_entries(self):
        shard = json.loads((REPO_ROOT / "research" / "byte-windows" / "fp-evm-rpc.json").read_text(encoding="utf-8"))
        rec = json.loads((PACKET_DIR / "records.json").read_text(encoding="utf-8"))
        for i, start in enumerate(STARTS):
            hits = [w for w in shard["windows"] if w["start"] == start]
            self.assertEqual(len(hits), 1, hex(start))
            self.assertEqual(hits[0]["end"], rec["records"][i]["end"])
            self.assertEqual(hits[0]["component"], "evm-rpc")
            self.assertEqual(hits[0].get("dependency"), "vendored-crates")
            current = hits[0]
            if start in {0x174E090, 0x174FE20, 0x174F360, 0x174D520, 0x174DEF0, 0x174EFF0, 0x174F040}:
                part = {0x174E090: "body", 0x174FE20: "extra", 0x174EFF0: "http", 0x174F040: "http"}.get(start, "forwarder")
                packet = f"research/work-items/RE-002-node115-hashbrown-hyper-{part}-link/"
                self.assertEqual(current["evidence"], packet + "linked-comparison.json")
                self.assertIsNone(current["relocations"])
                src = current["source"]
                self.assertEqual(src["path"], packet + "linked-code.bin")
                code = (REPO_ROOT / src["path"]).read_bytes()
                linked = code[src["offset"]:src["offset"] + src["length"]]
                self.assertEqual(len(linked), current["end"] - start)
                self.assertEqual(hashlib.sha256(linked).hexdigest(), rec["records"][i]["target_body_sha256"])
                for key in ("id", "component", "start", "end", "target", "target_body_sha256"):
                    self.assertEqual(current[key], current["prior_candidate"][key])
                current = current["prior_candidate"]
                self.assertEqual(current["source"]["body_sha256"], rec["records"][i]["source_body_sha256"])
            self.assertEqual(current["relocations"]["pointer"], ["records", i, "relocations"])
        self.assertEqual(rec["summary"]["total_bytes"], 2906)
        self.assertEqual(rec["records"][14]["source_offset"], 2673)
        self.assertEqual(rec["records"][13]["source_offset"], 2447)
        self.assertEqual(rec["records"][12]["source_offset"], 2353)

    def test_offline_log_records_rebuild_and_variants(self):
        log = (PACKET_DIR / "offline.log").read_text(encoding="utf-8")
        self.assertIn("PASS (REBUILD): 15 window bodies", log)
        self.assertIn("variant no_headermap_users  0x174d300:201B=ok 0x174f040:396B!=128B", log)
        self.assertIn("variant hyper_0_14_32       0x174d300:230B!=201B", log)
        self.assertIn("variant futures_0_3_34      0x174d300:201B=ok 0x174f040:128B=ok 0x174e090:694B!=694B", log)
        line = [l for l in log.splitlines() if l.startswith("variant default_cgus")]
        self.assertEqual(len(line), 1)
        self.assertIn("!=", line[0])
        self.assertIn("0x174e670:315B!=318B", log)


if __name__ == "__main__":
    unittest.main()
