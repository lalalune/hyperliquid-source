"""Offline check of the Szi(value, Perp) Debug formatter packet against node 115 (issue 3912)."""
import hashlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3912-szi-perp-debug"
sys.path.insert(0, str(ROOT / "research/work-items/RE-001-node115-genesis-account-cleanup"))
from rebuild import check, prior, sha  # noqa: E402


class SziPerpDebug(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((PACKET / "records.json").read_text())
        cls.raw = (PACKET / "objects.bin").read_bytes()
        cls.image = prior.NODE.read_bytes()

    def native(self, a, n):
        from elftools.elf.elffile import ELFFile
        import io
        elf = ELFFile(io.BytesIO(self.image))
        pos, = elf.address_offsets(a, n)
        return self.image[pos:pos+n]

    def test_manifest(self):
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split()
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_body_matches_outside_relocations(self):
        self.assertEqual(sha(self.image), prior.SHA)
        (row,) = self.doc["records"]
        self.assertEqual((row["start"], row["end"]), (0x42167b0, 0x4216874))
        native = self.native(row["start"], row["end"] - row["start"])
        metrics = check(row["start"], self.raw, row["relocations"], b"", native, b"")
        self.assertEqual(metrics["equal_non_relocation_bytes"], 160)
        self.assertEqual(metrics["non_relocation_bytes"], 160)
        bad = bytearray(native)
        bad[0x1b] ^= 1
        with self.assertRaises(AssertionError):
            check(row["start"], self.raw, row["relocations"], b"", bytes(bad), b"")

    def test_registered_once_under_assets(self):
        hits = []
        for f in (ROOT / "research/byte-windows").glob("*.json"):
            for w in json.loads(f.read_text())["windows"]:
                if w.get("target") == "node115" and w["start"] < 0x4216874 and 0x42167b0 < w["end"]:
                    hits.append((f.name, w["id"], w["component"]))
        self.assertEqual(hits, [("fp-assets.json", "node115-i3912-szi-perp-debug-42167b0", "assets")])


if __name__ == "__main__":
    unittest.main()
