"""RE-010 #3924. Offline checks for the timed arm-75 guard."""
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-dispatch-high-timed-evm-guard"


class TimedGuard(unittest.TestCase):
    def test_registered_source(self):
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'README.md', 'main.rs', 'verify.py', 'records.json', 'rebuilt.hex', 'offline.log'})
        subprocess.run(["sha256sum", "-c", "MANIFEST.sha256"], cwd=PACKET, check=True)
        index = json.loads((ROOT / "research/byte-windows.json").read_text())
        shard = "research/byte-windows/fp-action-dispatch.json"
        self.assertIn(shard, index["shards"])
        rows = json.loads((ROOT / shard).read_text())["windows"]
        row, = [w for w in rows if w["start"] < 0x58C1861 and w["end"] > 0x58C17E0]
        self.assertEqual((row["start"], row["end"]), (0x58C17E0, 0x58C1861))
        while "prior_candidate" in row and "relocations" not in row:
            row = row["prior_candidate"]
        self.assertEqual(row["relocations"], {"path": row["evidence"], "pointer": ["relocations"]})
        for name, field in [("records.json", row["evidence"]), ("rebuilt.hex", row["source"]["path"])]:
            path = PACKET / name
            self.assertEqual(ROOT / field, path)
            self.assertEqual(index["evidence_sha256"][field], hashlib.sha256(path.read_bytes()).hexdigest())
        body = bytes.fromhex((PACKET / "rebuilt.hex").read_text())
        record = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(record["linked"]["body"], body.hex())
        self.assertEqual(hashlib.sha256(body).hexdigest(), row["source"]["body_sha256"])
        self.assertEqual(record["target_sha256"], row["target_body_sha256"])
        self.assertEqual(record["differing_offsets"], [30, 31, 32])

    def test_rebuild_and_corruption(self):
        if not (shutil.which("rustup") and shutil.which("readelf") and importlib.util.find_spec("elftools")):
            self.skipTest("requires rustup, binutils and pyelftools")
        if subprocess.run(["rustup", "which", "--toolchain", "1.95.0", "rustc"],
                              capture_output=True).returncode != 0:
            self.skipTest("requires installed rustc 1.95.0")
        if not (ROOT / "artifacts/node/115/hl-node").exists():
            self.skipTest("requires node #115")
        subprocess.run([sys.executable, PACKET / "verify.py"], cwd=ROOT, check=True)
