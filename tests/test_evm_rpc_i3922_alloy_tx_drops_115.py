"""Tests for RE-011-i3922-alloy-tx-drops (Refs 3922)."""

import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))  # tests/, for replaced_rows
from replaced_rows import unfilled  # noqa: E402  (default pattern: relocation-fill packets only, which include the RE-002 i11390 waves)

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-011-i3922-alloy-tx-drops"
DEPENDENCY = {0x1718b60: "rust-core", 0x171ab30: "rust-core"}
COMPONENT = {0x1718b60: "foundation", 0x171ab30: "evm-rpc"}


class TestEvmRpcAlloyTxDrops115(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-i3922-alloy-tx-drops/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'offline.log', 'records.json', 'targets.json', 'verify.py'])
        rows = [line.split(None, 1) for line in (PACKET / "MANIFEST.sha256").read_text().splitlines()]
        self.assertGreaterEqual(len(rows), 6)
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_verify_self_test(self):
        res = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--self-test"],
                             capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertIn("PASS: 2/2 windows relocation-qualified, 643 B, 505 B raw-equal", res.stdout)
        self.assertIn("12 symbols to 12 destinations one-to-one", res.stdout)
        self.assertIn("5/5 negative controls rejected", res.stdout)

    def test_registry_entries(self):
        records = json.loads((PACKET / "records.json").read_text())["records"]
        shard = json.loads((ROOT / "research/byte-windows/fp-evm-rpc.json").read_text())
        # Each row as this packet registered it, before the RE-002 rust-core relocation waves filled its fields from #115.
        windows = [unfilled(w) for w in shard["windows"]]
        by_start = {w["start"]: w for w in windows
                    if w["source"]["path"].startswith("research/work-items/" + PACKET.name)}
        self.assertEqual(sorted(by_start), [0x1718b60, 0x171ab30])
        main = json.loads((ROOT / "research/byte-windows.json").read_text())["windows"]
        for start in (0x1718020, 0x1718120, 0x1718220):  # already registered callees, not re-registered here
            self.assertTrue(any(w["start"] == start for w in main))
        for i, rec in enumerate(records):
            if rec["start"] not in by_start:
                continue
            w = by_start[rec["start"]]
            self.assertEqual((w["end"], w["source"]["offset"], w["source"]["length"]),
                             (rec["end"], rec["source_offset"], rec["length"]))
            self.assertEqual(w["target_body_sha256"], rec["target_body_sha256"])
            self.assertEqual(w["source"]["body_sha256"], rec["source_body_sha256"])
            self.assertEqual(w["relocations"]["pointer"], ["records", i, "relocations"])
            self.assertEqual(w.get("dependency"), DEPENDENCY[rec["start"]])
            self.assertEqual(w["component"], COMPONENT[rec["start"]])
        pins = json.loads((ROOT / "research/byte-windows.json").read_text())["evidence_sha256"]
        for name in ("bodies.bin", "records.json"):
            rel = "research/work-items/" + PACKET.name + "/" + name
            self.assertEqual(pins[rel], hashlib.sha256((ROOT / rel).read_bytes()).hexdigest())


if __name__ == "__main__":
    unittest.main()
