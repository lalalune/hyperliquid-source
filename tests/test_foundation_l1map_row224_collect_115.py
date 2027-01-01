import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-l1map-row224-collect"
NODE = ROOT / "artifacts/node/115/hl-node"
STARTS = (0x2cfcad0, 0x2cfd920)


def load():
    sys.path[:0] = [str(ROOT / "research/work-items/RE-008-staking-jail-weights-3d6f520")]
    from census import eh_frame_records
    return eh_frame_records


class Row224Collect(unittest.TestCase):
    def setUp(self):
        self.doc = json.loads((PACKET / "census.json").read_text())
        self.body = (PACKET / "bodies.bin").read_bytes()

    def test_records(self):
        self.assertEqual([r["start"] for r in self.doc["records"]], list(STARTS))
        for r in self.doc["records"]:
            self.assertEqual(r["end"] - r["start"], len(self.body))
            self.assertEqual(r["placed_sha256"], r["target_sha256"])
            self.assertEqual(len(r["relocations"]), 11)

    def test_registered_once(self):
        paths = [ROOT / "research/byte-windows.json", *sorted((ROOT / "research/byte-windows").glob("*.json"))]
        windows = [w for p in paths for w in json.loads(p.read_text())["windows"]]
        for s in STARTS:
            self.assertEqual(len([w for w in windows if w["start"] < s + len(self.body) and w["end"] > s]), 1)

    @unittest.skipUnless(NODE.exists(), "node #115 not installed")
    def test_placed_body_equals_node(self):
        data = NODE.read_bytes()
        import io
        from elftools.elf.elffile import ELFFile
        elf = ELFFile(io.BytesIO(data))
        text = elf.get_section_by_name(".text")
        delta = text["sh_addr"] - text["sh_offset"]
        for r in self.doc["records"]:
            start = r["start"]
            body = bytearray(self.body)
            for f in r["relocations"]:
                p, dst = f["offset"], int(f["destination"], 16)
                self.assertEqual(body[p:p + 4], bytes(4))
                struct.pack_into("<i", body, p, dst - 4 - start - p)
            self.assertEqual(bytes(body), data[start - delta:start - delta + len(body)])

    @unittest.skipUnless(NODE.exists(), "node #115 not installed")
    def test_only_two_masked_copies(self):
        data = NODE.read_bytes()
        mask = {i for f in self.doc["records"][0]["relocations"] for i in range(f["offset"], f["offset"] + 4)}
        keep = [i for i in range(len(self.body)) if i not in mask]
        hits = []
        for fr in load()(data)[1]:
            if fr["end"] - fr["start"] != len(self.body):
                continue
            hits.append(fr["start"])
        import io
        from elftools.elf.elffile import ELFFile
        text = ELFFile(io.BytesIO(data)).get_section_by_name(".text")
        delta = text["sh_addr"] - text["sh_offset"]
        found = [s for s in hits if all(data[s - delta + i] == self.body[i] for i in keep)]
        self.assertEqual(found, list(STARTS))


if __name__ == "__main__":
    unittest.main()
