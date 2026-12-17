"""RE-008. Place the twelve Rust writer sections at their original #115 VAs."""
import hashlib
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import elf_index
import fde_extents

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ITEMS = ROOT / "research/work-items"


def place(row, source):
    linked = bytearray(source)
    for field, site in zip(row["relocations"], row["sites"], strict=True):
        pos = field["offset"]
        if (field["type"] not in (2, 4, 9) or field["width"] != 4 or
                field["addend"] != -4 or source[pos:pos+4] != bytes(4)):
            raise ValueError("unexpected RELA")
        delta = site["destination"] - (row["start"] + pos + 4)
        struct.pack_into("<i", linked, pos, delta)
    return linked


class TimedWriters(unittest.TestCase):
    def test_complete_sections_and_redirected_fields(self):
        image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        self.assertEqual(hashlib.sha256(image).hexdigest(), SHA)
        sections = elf_index.sections(image)
        text = next(s for s in sections if s["name"] == ".text")
        _, frames = fde_extents.eh_frame_records(image, sections)
        bounds = {(f["start"], f["end"]) for f in frames}
        seen = set()
        size = equal = fields = 0
        for packet, name in (("timeout-writers", "records"), ("tree-writers", "associated"),
                             ("timed-map", "records")):
            folder = ITEMS / ("RE-008-node115-consensus-" + packet)
            doc = json.loads((folder / (name + ".json")).read_bytes())
            self.assertEqual(doc["target_sha256"], SHA)
            blob = (folder / ("associated.bin" if name == "associated" else "bodies.bin")).read_bytes()
            for row in doc["records"]:
                start, end = row["start"], row["end"]
                with self.subTest(va=hex(start)):
                    self.assertIn((start, end), bounds)
                    self.assertNotIn(start, seen)
                    seen.add(start)
                    pos = text["offset"] + start - text["address"]
                    dst = image[pos:pos+end-start]
                    off = row["source_offset"]
                    src = blob[off:off+end-start]
                    self.assertEqual(hashlib.sha256(src).hexdigest(), row["source_body_sha256"])
                    self.assertEqual(hashlib.sha256(dst).hexdigest(), row["target_body_sha256"])
                    self.assertEqual(place(row, src), dst)
                    self.assertNotEqual(place(row, bytes([src[0] ^ 1]) + src[1:]), dst)
                    for i, site in enumerate(row["sites"]):
                        sites = row["sites"].copy()
                        sites[i] = dict(site, destination=site["destination"] + 1)
                        self.assertNotEqual(place(dict(row, sites=sites), src), dst)
                        fields += 1
                    size += len(dst)
                    equal += sum(x == y for x, y in zip(src, dst, strict=True))
        self.assertEqual((len(seen), size, equal, fields), (12, 7268, 7034, 66))
