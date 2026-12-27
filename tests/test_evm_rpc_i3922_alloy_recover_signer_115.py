"""Tests for RE-011-i3922-alloy-recover-signer (Refs 3922)."""

import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-011-i3922-alloy-recover-signer"
STARTS = [0x14353b0, 0x172e060, 0x1756b90]
DEPENDENCY = {s: "vendored-crates" for s in STARTS}
COMPONENT = {s: "evm-rpc" for s in STARTS}


class TestEvmRpcAlloyRecoverSigner115(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-i3922-alloy-recover-signer/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'offline.log', 'records.json', 'targets.json', 'verify.py'])
        rows = [line.split(None, 1) for line in (PACKET / "MANIFEST.sha256").read_text().splitlines()]
        self.assertGreaterEqual(len(rows), 6)
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_verify_self_test(self):
        res = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--self-test"],
                             capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertIn("PASS: 3/3 windows relocation-qualified, 2578 B, 2405 B raw-equal", res.stdout)
        self.assertIn("33 symbols to 33 destinations one-to-one", res.stdout)
        self.assertIn("5/5 negative controls rejected", res.stdout)

    def test_registry_entries(self):
        records = json.loads((PACKET / "records.json").read_text())["records"]
        shard = json.loads((ROOT / "research/byte-windows/fp-evm-rpc.json").read_text())
        prefix = "research/work-items/" + PACKET.name
        by_start = {}
        for w in shard["windows"]:
            cur = w
            while cur and not cur["source"]["path"].startswith(prefix):
                cur = cur.get("prior_candidate")
            if cur:
                self.assertEqual((w["start"], w["end"], w["target_body_sha256"]),
                                 (cur["start"], cur["end"], cur["target_body_sha256"]))
                by_start[cur["start"]] = cur
        self.assertEqual(sorted(by_start), STARTS)
        main = json.loads((ROOT / "research/byte-windows.json").read_text())["windows"]
        self.assertFalse(any(w["start"] in STARTS for w in main))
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
