import hashlib
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-node115-bridge-identity-batch-24"
TARGET = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, digest  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402


class BridgeIdentityBatch24Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = TARGET.read_bytes()
        assert digest(cls.image) == TARGET_SHA
        cls.bounds = {f["start"]: f["end"] for f in eh_frame_records(cls.image)[1]}
        text = next(s for s in sections(cls.image) if s["name"] == ".text")
        cls.text_off = text["offset"]
        cls.text_va = text["address"]
        cls.recorded = json.loads((PACKET / "records.json").read_text())
        cls.bodies = (PACKET / "bodies.bin").read_bytes()

    def target_slice(self, start: int, end: int) -> bytes:
        off = self.text_off + start - self.text_va
        return self.image[off:off + (end - start)]

    def test_manifest_and_zero_registry_lock(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-node115-bridge-identity-batch-24/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['Cargo.lock', 'Cargo.toml', 'README.md', 'bodies.bin', 'offline.log', 'probe.rs', 'records.json', 'verify.py'])
        lock = (PACKET / "Cargo.lock").read_text()
        self.assertNotIn("registry+", lock)
        manifest = (PACKET / "MANIFEST.sha256").read_text().splitlines()
        self.assertGreaterEqual(len(manifest), 7)
        for line in manifest:
            expected, rel = line.split("  ", 1)
            actual = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(actual, expected, rel)

    def test_recorded_comparisons_and_controls(self):
        records = self.recorded["records"]
        self.assertEqual(len(records), 13)
        total_bytes = 0
        for rec in records:
            start, end = rec["start"], rec["end"]
            size = end - start
            self.assertEqual(self.bounds[start], end)
            body = self.bodies[rec["source_offset"]:rec["source_offset"] + size]
            target = self.target_slice(start, end)
            self.assertEqual(digest(body), rec["source_body_sha256"])
            self.assertEqual(digest(target), rec["target_sha256"])
            rows = rec["relocations"]
            res = compare(body, target, rows)
            self.assertEqual(res, rec["comparison"])
            self.assertTrue(res["relocation_qualified"])
            self.assertFalse(res["raw_equal"])
            for i in range(len(rows)):
                self.assertFalse(compare(body, target, rows[:i] + rows[i + 1:])["relocation_qualified"])
            for off in rec["flips_rejected"]:
                bad = bytearray(body)
                bad[off] ^= 1
                self.assertFalse(compare(bad, target, rows)["relocation_qualified"])
            total_bytes += size
        self.assertEqual(total_bytes, 10005)


if __name__ == "__main__":
    unittest.main()
