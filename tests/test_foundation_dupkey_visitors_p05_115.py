"""Offline checks of the duplicate-key IndexMap visitors at 0x2b5d5d0, 0x2b5f7b0, 0x2b4fbe0 and 0x4704120 (RE-001 3906)."""
import sys
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from replaced_rows import packet_rows  # noqa: E402
PACKET = ROOT / "research/work-items/RE-001-node115-foundation-dupkey-visitors-p05"
spec = importlib.util.spec_from_file_location("foundation_dupkey_visitors_p05", PACKET / "verify.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)


class DupkeyVisitorsP05(unittest.TestCase):
    def test_manifest(self):
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'bodies.bin', 'census.json', 'harness/allocator-api2/Cargo.toml', 'harness/allocator-api2/src/lib.rs', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/crate_a/Cargo.toml', 'harness/crate_a/src/lib.rs', 'harness/crate_a/src/main.rs', 'harness/crate_b/Cargo.toml', 'harness/crate_b/src/lib.rs', 'harness/crate_b/src/main.rs', 'offline.log', 'README.md', 'verify.py'})
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            want, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), want, rel)

    def test_census(self):
        c = json.loads((PACKET / "census.json").read_text())
        self.assertEqual([w["start"] for w in c["windows"]], [0x2b4fbe0, 0x2b5d5d0, 0x2b5f7b0, 0x4704120])
        self.assertEqual((c["total_bytes"], c["total_raw_equal_bytes"]), (4382, 3965))
        self.assertTrue(all(w["relocation_qualified"] for w in c["windows"]))

    def test_bodies_and_shard(self):
        c = json.loads((PACKET / "census.json").read_text())
        shard = json.loads(verify.SHARD.read_text())
        shard["windows"] = packet_rows(ROOT, shard["windows"], PACKET.name)
        self.assertEqual(shard, verify.shard(c))
        img = verify.Image()
        pool = (PACKET / "bodies.bin").read_bytes()
        for w in c["windows"]:
            body = pool[w["offset"]:w["offset"] + w["length"]]
            tb = img.read(w["start"], w["length"])
            self.assertTrue(verify.byte_progress.compare(body, tb, w["relocations"])["relocation_qualified"])
            self.assertEqual(hashlib.sha256(tb).hexdigest(), w["target_body_sha256"])

    def test_registered_once(self):
        for va in (0x2b4fbe0, 0x2b5d5d0, 0x2b5f7b0, 0x4704120):
            rows = [w for p in sorted((ROOT / "research/byte-windows").glob("*.json"))
                    for w in json.loads(p.read_text())["windows"] if w["start"] == va and w["target"] == "node115"]
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["component"], "foundation")


if __name__ == "__main__":
    unittest.main()
