"""RE-010 issue 3914: node 115 agent-prune std retain_mut 0x3d97260 matches (relocation-checked); closure 0x3da7d60 is PARTIAL."""
import hashlib
import json
from pathlib import Path
from shutil import which
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-agent-prune-retain"
CLOSURE = dict(matched_in_order=182, rebuild_bytes=991, rebuild_instructions=256, target_bytes=984,
               target_instructions=256)


class AgentPruneRetain115Tests(unittest.TestCase):
    def test_packet_replays(self):
        if which("cargo") is None or not (ROOT / "artifacts/node/115/hl-node").exists():
            self.skipTest("cargo or the node 115 artifact is unavailable")
        out = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT,
                             check=True, capture_output=True, text=True).stdout.strip().splitlines()
        self.assertEqual(json.loads(out[0]), [1, 366, 338, 338])
        self.assertEqual(json.loads(out[1]), CLOSURE)

    def test_records(self):
        records = json.loads((PACKET / "records.json").read_text())
        f = records["functions"]["retain_mut"]
        self.assertEqual((f["fde"]["start"], f["fde"]["end"]), (0x3d97260, 0x3d973ce))
        self.assertTrue(f["comparison"]["relocation_qualified"])
        self.assertEqual(len(f["relocations"]), 7)
        self.assertEqual(records["closure_partial"], CLOSURE)
        body = (PACKET / "body.bin").read_bytes()
        self.assertEqual(hashlib.sha256(body).hexdigest(), f["source_body_sha256"])

    def test_registered_as_dependency(self):
        registry = json.loads((ROOT / "research/byte-windows/dep-rust-alloc-02.json").read_text())
        hit = [w for w in registry["windows"] if w["id"] == "node115-i3914-agent-prune-retain-mut-3d97260"]
        self.assertEqual(len(hit), 1)
        self.assertEqual((hit[0]["start"], hit[0]["end"], hit[0]["dependency"]), (0x3d97260, 0x3d973ce, "rust-alloc"))
        for shard in (ROOT / "research/byte-windows").glob("*.json"):
            for w in json.loads(shard.read_text())["windows"]:
                self.assertFalse(w.get("target") == "node115" and w["start"] < 0x3da8138 and w["end"] > 0x3da7d60,
                                 "closure 0x3da7d60 is partial and must stay unregistered")

    def test_manifest_binds_packet(self):
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
