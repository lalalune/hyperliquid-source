"""Tests for RE-011-i3922-jsonrpsee-server-glue (Refs 3922)."""

import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-011-i3922-jsonrpsee-server-glue"
DEPENDENCY_STARTS = {0x2D0E8B0, 0x2D0E980, 0x2D0EA50, 0x2D0F2E0, 0x2D0F5A0}


class TestJsonrpseeServerGlue115(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-i3922-jsonrpsee-server-glue/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/filler.rs', 'harness/src/lib.rs', 'harness/src/main.rs', 'offline.log', 'records.json', 'targets.json', 'verify.py'])
        rows = [line.split(None, 1) for line in (PACKET / "MANIFEST.sha256").read_text().splitlines()]
        self.assertGreaterEqual(len(rows), 10)
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_verify_self_test(self):
        res = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--self-test"],
                             capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertIn("PASS: 19/19 windows relocation-qualified, 18772 B, 17281 B raw-equal", res.stdout)
        self.assertIn("86 symbols to 86 destinations one-to-one", res.stdout)
        self.assertIn("5/5 negative controls rejected", res.stdout)

    def test_registry_entries(self):
        records = json.loads((PACKET / "records.json").read_text())["records"]
        shard = json.loads((ROOT / "research/byte-windows/fp-evm-rpc.json").read_text())
        def _origin(w):
            cur = w
            while not cur["source"]["path"].startswith("research/work-items/" + PACKET.name) and "prior_candidate" in cur:
                cur = cur["prior_candidate"]
            return cur
        by_start = {w["start"]: _origin(w) for w in shard["windows"]
                    if _origin(w)["source"]["path"].startswith("research/work-items/" + PACKET.name)}
        self.assertEqual(len(by_start), 19)
        for i, rec in enumerate(records):
            w = by_start[rec["start"]]
            self.assertEqual((w["end"], w["source"]["offset"], w["source"]["length"]),
                             (rec["end"], rec["source_offset"], rec["length"]))
            self.assertEqual(w["target_body_sha256"], rec["target_body_sha256"])
            self.assertEqual(w["source"]["body_sha256"], rec["source_body_sha256"])
            self.assertEqual(w["relocations"]["pointer"], ["records", i, "relocations"])
            self.assertEqual(w.get("dependency"), "vendored-crates" if rec["start"] in DEPENDENCY_STARTS else None)
        pins = json.loads((ROOT / "research/byte-windows.json").read_text())["evidence_sha256"]
        for name in ("bodies.bin", "records.json"):
            rel = "research/work-items/" + PACKET.name + "/" + name
            self.assertEqual(pins[rel], hashlib.sha256((ROOT / rel).read_bytes()).hexdigest())


if __name__ == "__main__":
    unittest.main()
