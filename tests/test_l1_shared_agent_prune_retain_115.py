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

    def test_one_closure_registration_and_linked_owner_lookup(self):
        # The original 991-byte partial above still has no registration.
        index = json.loads((ROOT / "research/byte-windows.json").read_text())
        docs = (json.loads((ROOT / shard).read_text()) for shard in index["shards"])
        windows = index["windows"] + [w for doc in docs for w in doc["windows"]]
        w, = [w for w in windows
              if w["target"] == "node115" and w["start"] < 0x3da8138 and w["end"] > 0x3da7d60]
        self.assertEqual((w["start"], w["end"], w["component"]), (0x3da7d60, 0x3da8138, "l1-shared"))
        self.assertIsNone(w.get("dependency"))
        orig = w
        while isinstance(orig, dict) and orig.get("evidence") != "research/work-items/RE-001-node115-l1shared-low-extra-prune/records.json" and "prior_candidate" in orig:
            orig = orig["prior_candidate"]
        self.assertEqual(orig["evidence"], "research/work-items/RE-001-node115-l1shared-low-extra-prune/records.json")
        linked = "research/work-items/RE-001-agent-filter-3da7d60/census.json"
        records = json.loads((ROOT / linked).read_text())["records"]
        record = records[1]
        owner, = [r for r in windows if r["target"] == "node115" and r["start"] == 0x4716520]
        self.assertEqual((owner["end"], owner["dependency"]), (0x47166c5, "vendored-crates"))
        self.assertEqual(owner["evidence"], linked)
        self.assertEqual(records[6]["comparison"]["equal_non_relocation_bytes"], 405)
        self.assertEqual(records[7]["comparison"]["raw_equal_bytes"], 471)
        self.assertEqual(record["calls"][0]["probe_va"], hex(records[6]["source_fde"]["start"]))
        self.assertEqual(len(record["calls"]), 12)
        self.assertEqual(record["comparison"]["equal_non_relocation_bytes"], 936)
        self.assertTrue(record["comparison"]["relocation_qualified"])
        self.assertEqual(record["target_fde"]["lsda_hex"], record["source_fde"]["lsda_hex"])

    def test_manifest_binds_packet(self):
        lines = (PACKET / "MANIFEST.sha256").read_text().splitlines()
        entries = [line.split("  ", 1) for line in lines]
        names = sorted(name for _, name in entries)
        # The manifest must pin each packet file exactly once. The digest
        # loop below only checks names listed in the manifest, so a dropped
        # entry is never checked and a duplicated entry still passes.
        # Require the exact entry list (duplicates preserved).
        self.assertEqual(names, sorted([
            "README.md", "body.bin", "offline.log", "probe/Cargo.lock",
            "probe/Cargo.toml", "probe/found/Cargo.toml", "probe/found/src/lib.rs",
            "probe/src/main.rs", "records.json", "verify.py",
        ]))
        self.assertEqual(len(names), len(set(names)))
        for digest, name in entries:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
