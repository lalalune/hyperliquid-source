"""Check the optional pair writer and native call bindings without compiling the probe."""
import hashlib
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress
import elf_index

PACKET = ROOT / "research/work-items/RE-009-node115-abci-optional-pair"
VA = 0x52f01e0
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


class OptionalPair115(unittest.TestCase):
    def test_body_and_all_calls(self):
        node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        self.assertEqual(digest(node), SHA)
        section, = [s for s in elf_index.sections(node) if s["name"] == ".text"]
        start = VA - section["address"] + section["offset"]
        native = node[start:start+889]
        doc = json.loads((PACKET / "census.json").read_bytes())
        self.assertEqual(doc["target_sha256"], SHA)
        row, = doc["records"]
        reg, = json.loads((ROOT / "research/byte-windows/abci-optional-pair.json").read_bytes())["windows"]
        self.assertEqual((reg["start"], reg["end"], row["start"], row["end"]),
                         (VA, VA+889, VA, VA+889))
        self.assertEqual((reg["component"], reg["dependency"]), ("abci", "vendored-crates"))
        self.assertEqual((ROOT / reg["evidence"], ROOT / reg["source"]["path"]),
                         (PACKET / "census.json", PACKET / "bodies.bin"))
        data = (PACKET / "bodies.bin").read_bytes()
        raw = data[:889]
        self.assertEqual(digest(raw), reg["source"]["body_sha256"])
        self.assertEqual(digest(native), reg["target_body_sha256"])
        self.assertEqual(digest(raw), row["source_body_sha256"])
        self.assertEqual(digest(native), row["target_body_sha256"])
        fields = row["relocations"]
        cmp = byte_progress.compare(raw, native, fields)
        self.assertEqual(cmp, row["comparison"])
        self.assertEqual((cmp["raw_equal_bytes"], cmp["equal_non_relocation_bytes"]),
                         (846, 837))
        self.assertTrue(cmp["relocation_qualified"])
        self.assertFalse(byte_progress.compare(bytes([raw[0]^1])+raw[1:], native, fields)
                         ["relocation_qualified"])
        placed = bytearray(raw)
        expected = [0x5322a70, 0x57ceba0, 0x57d00b0, 0x64df4a0, 0x57d0b20,
                    0x5324f50, 0x64df4a0, 0x5963650, 0x5963650, 0x5963a10,
                    0x5963a10, 0x64df4a0, 0x63f0a50]
        for f, binding, addr in zip(fields, row["bindings"], expected, strict=True):
            k = f["offset"]
            self.assertEqual((f["addend"], f["kind"], f["width"]),
                             (-4, 9 if addr == 0x64df4a0 else 4, 4))
            self.assertEqual(binding["destination"], hex(addr))
            self.assertEqual(raw[k:k+4], bytes(4))
            struct.pack_into("<i", placed, k, addr-(VA+k+4))
        self.assertEqual(placed, native)
        self.assertEqual(row["hits"], [VA])
        self.assertEqual(row["peers"], 27)
        for key in ("range", "cfa", "cie", "lsda", "sites", "types", "filters"):
            self.assertEqual(row["unwind"][key], row["object_frame"][key])
        self.assertEqual([x["length"] for x in doc["controls"]], [867, 352])
        for x in doc["controls"]:
            body = data[x["offset"]:x["offset"]+x["length"]]
            self.assertEqual(digest(body), x["sha256"])


if __name__ == "__main__":
    unittest.main()
