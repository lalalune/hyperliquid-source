"""RE-009 #3912: block-read JoinHandle poll 0x2e4b3d0 (packet RE-009-i3912-block-read-join-poll)."""
import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-009-i3912-block-read-join-poll"
TARGET = ROOT / "artifacts" / "node" / "115" / "hl-node"
START, END = 0x2e4b3d0, 0x2e4b532


def sha(data):
    return hashlib.sha256(data).hexdigest()


def target_body(start, size):
    from elftools.elf.elffile import ELFFile
    with TARGET.open("rb") as f:
        for s in ELFFile(f).iter_sections():
            if s["sh_flags"] & 4 and s["sh_addr"] <= start < s["sh_addr"] + s["sh_size"]:
                o = start - s["sh_addr"]
                return s.data()[o:o + size]
    raise AssertionError("no text section")


def place(start, code, fields):
    out = bytearray(code)
    for f in fields:
        i = f["offset"]
        value = f["reference"] + f["addend"] - start - i
        if f["kind"] == 22:
            rex, _, modrm = code[i - 3:i]
            out[i - 3:i] = bytes([72 + (rex == 76), 199, 192 | ((modrm >> 3) & 7)])
            value = f["reference"]
        out[i:i + 4] = value.to_bytes(4, "little", signed=True)
    return bytes(out)


class BlockReadJoinPoll(unittest.TestCase):
    def setUp(self):
        self.doc = json.loads((PACKET / "records.json").read_text())
        self.body = (PACKET / "bodies.bin").read_bytes()

    def test_manifest(self):
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ", 1)
            self.assertEqual(sha((PACKET / name).read_bytes()), digest, name)

    def test_record_and_registry(self):
        (row,) = self.doc["records"]
        self.assertEqual((row["start"], row["end"], row["bytes"]), (START, END, len(self.body)))
        self.assertEqual(sha(self.body), row["source_body_sha256"])
        self.assertTrue(row["relocation_qualified"])
        self.assertEqual(len(row["relocations"]), 13)
        self.assertEqual(row["masked_matches"], [START])
        shard = json.loads((ROOT / "research" / "byte-windows" / "dep-vendored-crates-06.json").read_text())
        windows = shard if isinstance(shard, list) else shard["windows"]
        (w,) = [w for w in windows if w["id"] == "node115-i3912-block-read-join-2e4b3d0"]
        self.assertEqual((w["start"], w["end"], w["component"], w["dependency"]), (START, END, "storage", "vendored-crates"))
        self.assertEqual(w["source"]["body_sha256"], row["source_body_sha256"])
        self.assertEqual(w["target_body_sha256"], row["target_body_sha256"])

    @unittest.skipUnless(TARGET.exists(), "node 115 artifact not present")
    def test_placement_reproduces_target(self):
        (row,) = self.doc["records"]
        code = target_body(START, END - START)
        self.assertEqual(sha(code), row["target_body_sha256"])
        self.assertEqual(place(START, self.body, row["relocations"]), code)
        bad = bytearray(self.body)
        bad[1] ^= 1
        self.assertNotEqual(place(START, bytes(bad), row["relocations"]), code)


if __name__ == "__main__":
    unittest.main()
