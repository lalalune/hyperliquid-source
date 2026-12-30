"""Replay of RE-004-node115-reserve-accumulator-fallible from its committed body and records (no build)."""
import hashlib
import io
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-004-node115-reserve-accumulator-fallible"


class ReserveAccumulatorFallible(unittest.TestCase):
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
        self.assertEqual((row["start"], row["end"]), (0x420ef00, 0x420f0c0))
        native = self.read(row["start"], 448)
        self.assertEqual(hashlib.sha256(native).hexdigest(), row["target_body_sha256"])
        self.assertEqual(hashlib.sha256(self.raw).hexdigest(), row["source_body_sha256"])
        metrics = self.replay.check(row["start"], self.raw, row["relocations"], b"", native, b"")
        self.assertEqual(metrics["raw_equal_bytes"], 392)
        for i in range(0, 448, 7):
            bad = bytearray(native)
            bad[i] ^= 1
            with self.assertRaises(AssertionError):
                self.replay.check(row["start"], self.raw, row["relocations"], b"", bytes(bad), b"")

    def test_field_keys_and_f64_writer(self):
        row, = self.doc["records"]
        lits = [f["literal"] for f in row["relocations"] if "literal" in f]
        self.assertEqual(lits, ["spot", "order_ntl", "max_px", "ema"])
        f64, = [h for h in self.doc["helpers"] if h["start"] == 0x4199450]
        self.assertEqual((f64["source_size"], f64["target_size"]), (486, 486))
        self.assertIn("serialize_f64", f64["symbol"])

    def test_credited_once(self):
        sys.path.insert(0, str(ROOT / "tools"))
        import byte_progress
        rows = byte_progress.load_registry(ROOT, "research/byte-windows.json")["windows"]
        found = [r["id"] for r in rows if r.get("target") == "node115" and r["start"] < 0x420f0c0 and 0x420ef00 < r["end"]]
        self.assertEqual(found, ["node115-re004-rafall-420ef00"])

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-004-node115-reserve-accumulator-fallible/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'build.sh', 'check.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'objects.bin', 'offline.log', 'records.json'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)


if __name__ == "__main__":
    unittest.main()
