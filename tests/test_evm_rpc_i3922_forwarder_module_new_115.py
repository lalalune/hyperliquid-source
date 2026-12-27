"""Tests for RE-011-i3922-forwarder-module-new (Refs 3922)."""

import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-011-i3922-forwarder-module-new"
DEPENDENCY = {0x16b4720: "vendored-crates"}


class TestEvmRpcForwarderModuleNew115(unittest.TestCase):
    def test_manifest(self):
        rows = [line.split(None, 1) for line in (PACKET / "MANIFEST.sha256").read_text().splitlines()]
        self.assertEqual({name.strip() for _, name in rows}, {'bodies.bin', 'cgusim-evmrpc.json', 'harness/base/Cargo.toml', 'harness/base/src/lib.rs', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/evmrpc/Cargo.toml', 'harness/evmrpc/src/lib.rs', 'harness/src/main.rs', 'offline.log', 'README.md', 'records.json', 'simulate.py', 'targets.json', 'verify.py'})
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_verify_self_test(self):
        res = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--self-test"],
                             capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertIn("PASS: 2/2 windows relocation-qualified, 362 B, 296 B raw-equal", res.stdout)
        self.assertIn("9 symbols to 9 destinations one-to-one", res.stdout)
        self.assertIn("5/5 negative controls rejected", res.stdout)

    def test_registry_entries(self):
        records = json.loads((PACKET / "records.json").read_text())["records"]
        shard = json.loads((ROOT / "research/byte-windows/fp-evm-rpc.json").read_text())
        by_start = {w["start"]: w for w in shard["windows"]
                    if w["source"]["path"].startswith("research/work-items/" + PACKET.name)}
        self.assertEqual(sorted(by_start), [0x16b4720])
        main = json.loads((ROOT / "research/byte-windows.json").read_text())["windows"]
        self.assertTrue(any(w["start"] == 0x16bc1a0 and w["end"] == 0x16bc204 for w in main))  # already registered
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
            self.assertEqual(w["component"], "evm-rpc")
        pins = json.loads((ROOT / "research/byte-windows.json").read_text())["evidence_sha256"]
        for name in ("bodies.bin", "records.json"):
            rel = "research/work-items/" + PACKET.name + "/" + name
            self.assertEqual(pins[rel], hashlib.sha256((ROOT / rel).read_bytes()).hexdigest())


if __name__ == "__main__":
    unittest.main()
