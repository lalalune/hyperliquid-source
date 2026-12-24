"""RE-004 (#3908): one rebuilt SideMap writer against its two node #115 copies."""
import hashlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REL = "research/work-items/RE-004-node115-i3908-pair-a"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress
import elf_index

STARTS = {0x2271760: 0x22718C4, 0x41A5600: 0x41A5764}


class SideMapPair(unittest.TestCase):
    def test_windows_match_and_corruption_is_rejected(self):
        node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        self.assertEqual(hashlib.sha256(node).hexdigest(),
                         "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        text = next(s for s in elf_index.sections(node) if s["name"] == ".text")
        body = (ROOT / REL / "body.bin").read_bytes()
        rows = json.loads((ROOT / REL / "records.json").read_text())["relocations"]
        field = {r["offset"] + k for r in rows for k in range(4)}
        mine = {w["start"]: w for w in byte_progress.load_registry(ROOT)["windows"]
                if w["id"].startswith("node115-i3908-side-map-pair-")}
        self.assertEqual({s: w["end"] for s, w in mine.items()}, STARTS)
        for start, end in STARTS.items():
            at = text["offset"] + start - text["address"]
            target = node[at:at + end - start]
            self.assertEqual(hashlib.sha256(target).hexdigest(), mine[start]["target_body_sha256"])
            got = byte_progress.compare(body, target, rows)
            self.assertEqual((got["non_relocation_bytes"], got["equal_non_relocation_bytes"]), (324, 324))
            for off in range(len(body)):
                if off not in field:
                    bad = bytearray(body)
                    bad[off] ^= 1
                    diff = byte_progress.compare(bytes(bad), target, rows)["non_relocation_difference_offsets"]
                    self.assertEqual(diff, [off])


if __name__ == "__main__":
    unittest.main()
