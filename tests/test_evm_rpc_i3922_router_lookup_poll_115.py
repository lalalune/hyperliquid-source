"""RE-011 lookup, its direct calls and the original #115 bindings."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-i3922-router-lookup-poll-115"
SHARD = ROOT / "research/byte-windows/evm-rpc-router-lookup-poll.json"
NODE = ROOT / "artifacts/node/115/hl-node"


class RouterLookupPoll115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((PACKET / "records.json").read_text())

    def test_manifest_and_windows(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-i3922-router-lookup-poll-115/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'build.sh', 'compare.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'offline.log', 'records.json'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, path = line.split()
            self.assertEqual(hashlib.sha256((PACKET / path).read_bytes()).hexdigest(), digest, path)
        self.assertEqual(self.doc["target_sha256"],
                         "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        bodies = (PACKET / "bodies.bin").read_bytes()
        expected = {
            0x2E38640: (3550, 3296, 64),
            0x1D78410: (367, 338, 8),
            0x2DD99F0: (121, 99, 6),
            0x2DF9330: (75, 59, 4),
        }
        self.assertEqual(len(bodies), 4113)
        win, = json.loads(SHARD.read_text())["windows"]
        pkt_ev = (PACKET / "records.json").relative_to(ROOT).as_posix()
        orig = win
        while orig["evidence"] != pkt_ev and "prior_candidate" in orig:
            orig = orig["prior_candidate"]
        self.assertEqual(orig["evidence"], pkt_ev)
        self.assertEqual(win["start"], 0x2E38640)
        self.assertNotIn("dependency", win)
        self.assertEqual(orig["relocations"]["pointer"], ["records", 0, "relocations"])
        for index, r in enumerate(self.doc["records"]):
            off, size = r["source_offset"], r["end"] - r["start"]
            score = r["comparison"]
            self.assertEqual((size, score["raw_equal_bytes"], len(r["relocations"])),
                             expected.pop(r["start"]))
            if index == 0:
                self.assertEqual((off, size), (orig["source"]["offset"], orig["source"]["length"]))
                self.assertEqual((r["start"], r["end"]), (win["start"], win["end"]))
                self.assertEqual(win["target_body_sha256"], r["target_body_sha256"])
                self.assertEqual(orig["source"]["body_sha256"], r["source_body_sha256"])
            self.assertEqual(hashlib.sha256(bodies[off:off+size]).hexdigest(), r["source_body_sha256"])
            self.assertEqual(score["equal_non_relocation_bytes"], size - 4*len(r["relocations"]))
            self.assertEqual(r["target_fde"]["cfi"], r["source_fde"]["cfi"])
            self.assertEqual(r["target_fde"]["sites"], r["source_fde"]["sites"])
        self.assertFalse(expected)

    def test_single_and_batch_share_lookup(self):
        poll, *callees = self.doc["records"]
        self.assertEqual([entry["pc"] for entry in poll["caller"]["calls"]], [0x2E3D46E, 0x2E3E745])
        self.assertEqual(poll["bindings"][0]["target_data"], [0x31, 0xB9F, 0xB92, 0xBF])
        self.assertEqual([arm["code"] for arm in self.doc["error_codes"]], [-32700, -32600, -32601, -32601])
        for row in callees:
            calls = [b for b in poll["bindings"] if b["target"] == row["start"]]
            self.assertEqual({b["source"] for b in calls}, {row["linked_va"]})
            self.assertEqual([b["offset"] + poll["start"] - 1 for b in calls],
                             [c["pc"] for c in row["caller"]["calls"]])

    @unittest.skipUnless(NODE.is_file() and NODE.stat().st_size > 1 << 20, "node #115 missing")
    def test_target_comparison_and_controls(self):
        result = subprocess.run([sys.executable, "-B", str(PACKET / "compare.py")],
                                cwd=ROOT, check=True, text=True, capture_output=True)
        self.assertIn(result.stdout, (PACKET / "offline.log").read_text())
        self.assertIn("Rejected 4113 single-bit changes", result.stdout)


if __name__ == "__main__":
    unittest.main()
