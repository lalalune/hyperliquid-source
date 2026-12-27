"""Offline proof of the jsonrpsee parse windows and their caller bindings."""
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-011-i3922-evm-rpc-parse-errors"
NODE = ROOT / "artifacts/node/115/hl-node"
SHARD = ROOT / "research/byte-windows/evm-rpc-parse-errors.json"


class EvmRpcParseErrors115Test(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-i3922-evm-rpc-parse-errors/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'build.sh', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'helpers.log', 'helpers.py', 'objects.py', 'offline.log', 'rebuild.log', 'records.json', 'verify.py'])
        for line in (PKT / "MANIFEST.sha256").read_text().splitlines():
            checksum, name = line.split()
            self.assertEqual(hashlib.sha256((PKT / name).read_bytes()).hexdigest(), checksum, name)

    def test_registered_sources(self):
        shard = json.loads(SHARD.read_text())
        doc = json.loads((PKT / "records.json").read_text())
        blob = (PKT / "bodies.bin").read_bytes()
        self.assertEqual(len(blob), 1976)
        self.assertEqual(hashlib.sha256(blob).hexdigest(), doc["bodies_sha256"])
        self.assertEqual([r["start"] for r in doc["records"]], [0x173F540, 0x2F1DFE0, 0x2F1E1E0])
        self.assertEqual(len(doc["xrefs"]), 19)
        self.assertEqual(sum(len(r["fields"]) for r in doc["xrefs"]), 53)
        self.assertEqual(len(shard["windows"]), 3)
        pkt_ev = (PKT / "records.json").relative_to(ROOT).as_posix()
        for i, w in enumerate(shard["windows"]):
            r = doc["records"][i]
            orig = w
            while orig["evidence"] != pkt_ev and "prior_candidate" in orig:
                orig = orig["prior_candidate"]
            self.assertEqual(orig["evidence"], pkt_ev)
            self.assertEqual((w["component"], w["dependency"]), ("evm-rpc", "vendored-crates"))
            self.assertEqual(orig["relocations"]["pointer"], ["records", i, "relocations"])
            self.assertEqual((w["start"], w["end"]), (r["start"], r["end"]))
            self.assertEqual(orig["source"]["offset"], r["source_offset"])
            self.assertEqual(orig["source"]["body_sha256"], r["source_body_sha256"])
            self.assertEqual(w["target_body_sha256"], r["target_body_sha256"])

    @unittest.skipUnless(NODE.is_file() and NODE.stat().st_size > 1 << 20, "node #115 artifact unavailable")
    @unittest.skipUnless(importlib.util.find_spec("capstone"), "Capstone unavailable")
    def test_offline_and_corruption_controls(self):
        proof = subprocess.check_output([sys.executable, "-B", str(PKT / "verify.py")], cwd=ROOT)
        self.assertEqual(proof, (PKT / "offline.log").read_bytes())
        self.assertIn(b"55 fields, 0 differences outside fields", proof)
        self.assertIn(b"PASS 24 static objects, 1121 B, 25 absolute edges", proof)
        self.assertIn(b"PASS 24 corruption controls", proof)


if __name__ == "__main__":
    unittest.main()
