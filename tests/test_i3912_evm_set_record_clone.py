"""Offline check of the evm set record clone packet against node 115 (issue 3912)."""
import hashlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3912-evm-set-record-clone"
sys.path.insert(0, str(ROOT / "research/work-items/RE-001-node115-genesis-account-cleanup"))
from rebuild import check, prior, sha  # noqa: E402


class SetRecordClone(unittest.TestCase):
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
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['README.md', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/b/Cargo.toml', 'harness/b/src/main.rs', 'harness/l/Cargo.toml', 'harness/l/src/lib.rs', 'objects.bin', 'offline.log', 'records.json', 'replay.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split()
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_body_matches_outside_relocations(self):
        self.assertEqual(sha(self.image), prior.SHA)
        (row,) = self.doc["records"]
        self.assertEqual((row["start"], row["end"]), (0x3ec4290, 0x3ec43cf))
        native = self.native(row["start"], row["end"] - row["start"])
        metrics = check(row["start"], self.raw, row["relocations"], b"", native, b"")
        self.assertEqual(metrics["equal_non_relocation_bytes"], 287)
        self.assertEqual(metrics["non_relocation_bytes"], 287)
        bad = bytearray(native)
        bad[2] ^= 1
        with self.assertRaises(AssertionError):
            check(row["start"], self.raw, row["relocations"], b"", bytes(bad), b"")

    def test_registered_once_as_dependency(self):
        hits = []
        for f in (ROOT / "research/byte-windows").glob("*.json"):
            for w in json.loads(f.read_text())["windows"]:
                if w.get("target") == "node115" and w["start"] < 0x3ec43cf and 0x3ec4290 < w["end"]:
                    hits.append((f.name, w["id"], w["component"]))
        self.assertEqual(hits, [("fp-evm.json", "node115-i3912-evm-set-record-clone-3ec4290", "evm")])


if __name__ == "__main__":
    unittest.main()
