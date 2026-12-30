"""Replay of RE-004-node115-token-info-shared-fields from its committed body and records (no build)."""
import hashlib
import io
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-004-node115-token-info-shared-fields"


class TokenInfoSharedFields(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        sys.path.insert(0, str(ROOT / "research/work-items/RE-001-node115-genesis-account-cleanup"))
        sys.path.insert(0, str(ROOT / "research/work-items/RE-001-node115-runtime-config-rmp"))
        import replay
        from elftools.elf.elffile import ELFFile
        cls.replay = replay
        cls.image = replay.prior.NODE.read_bytes()
        cls.elf = ELFFile(io.BytesIO(cls.image))
        cls.doc = json.loads((PACKET / "records.json").read_text())
        cls.raw = (PACKET / "objects.bin").read_bytes()

    def read(self, a, n):
        pos, = self.elf.address_offsets(a, n)
        return self.image[pos:pos+n]

    def test_body_matches_with_relocations(self):
        row, = self.doc["records"]
        self.assertEqual((row["start"], row["end"]), (0x3c44290, 0x3c446c4))
        native = self.read(row["start"], 1076)
        self.assertEqual(hashlib.sha256(native).hexdigest(), row["target_body_sha256"])
        self.assertEqual(hashlib.sha256(self.raw).hexdigest(), row["source_body_sha256"])
        metrics = self.replay.check(row["start"], self.raw, row["relocations"], b"", native, b"")
        self.assertEqual(metrics["raw_equal_bytes"], 976)
        for i in range(0, 1076, 7):
            bad = bytearray(native)
            bad[i] ^= 1
            with self.assertRaises(AssertionError):
                self.replay.check(row["start"], self.raw, row["relocations"], b"", bytes(bad), b"")

    def test_keyed_field_writers(self):
        keyed = [h for h in self.doc["helpers"] if h.get("keyed")]
        self.assertEqual(sorted((h["start"], h["source_size"], h["target_size"]) for h in keyed),
                         [(0x3d30690, 324, 324), (0x3d35e90, 86, 86)])
        row, = self.doc["records"]
        lits = {f["literal"] for f in row["relocations"] if "literal" in f}
        self.assertTrue({"seeded_usdc", "non_circulating_users", "deployer", "spots"} <= lits)

    def test_credited_once(self):
        sys.path.insert(0, str(ROOT / "tools"))
        import byte_progress
        rows = byte_progress.load_registry(ROOT, "research/byte-windows.json")["windows"]
        found = [r["id"] for r in rows if r.get("target") == "node115" and r["start"] < 0x3c446c4 and 0x3c44290 < r["end"]]
        self.assertEqual(found, ["node115-re004-tokinfo-shared-3c44290"])

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-004-node115-token-info-shared-fields/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'build.sh', 'check.py', 'objects.bin', 'offline.log', 'records.json', 'replies.rs'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)


if __name__ == "__main__":
    unittest.main()
