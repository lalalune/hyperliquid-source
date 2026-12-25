"""Pinned ELF, resolver body, bindings, jump table, unwind and controls."""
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

PACKET = ROOT / "research/work-items/RE-009-node115-abci-version-resolver"
VA, END = 0x50d9c50, 0x50da0d2
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


class VersionResolver115(unittest.TestCase):
    def test_resolver(self):
        node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        self.assertEqual(digest(node), SHA)
        sections = [s for s in elf_index.sections(node) if s["flags"] & 2]

        def read(addr, n):
            s, = [s for s in sections if 0 <= addr - s["address"] <= s["size"]-n]
            offset = s["offset"] + addr - s["address"]
            return node[offset:offset+n]

        native = read(VA, END-VA)
        blob = (PACKET / "bodies.bin").read_bytes()
        raw = blob[:END-VA]
        doc = json.loads((PACKET / "census.json").read_bytes())
        row, = doc["records"]
        reg, = json.loads((ROOT / "research/byte-windows/abci-version-resolver.json").read_bytes())["windows"]
        self.assertEqual(doc["target_sha256"], SHA)
        self.assertEqual((reg["start"], reg["end"], row["start"], row["end"]), (VA, END, VA, END))
        self.assertEqual(reg["component"], "abci")
        self.assertNotIn("dependency", reg)
        orig = reg
        while ROOT / orig["evidence"] != PACKET / "census.json" and "prior_candidate" in orig:
            orig = orig["prior_candidate"]
        self.assertEqual((ROOT / orig["source"]["path"], ROOT / orig["evidence"]),
                         (PACKET / "bodies.bin", PACKET / "census.json"))
        self.assertEqual(digest(raw), orig["source"]["body_sha256"])
        self.assertEqual(digest(native), reg["target_body_sha256"])
        self.assertEqual(digest(raw), row["source_body_sha256"])
        self.assertEqual(digest(native), row["target_body_sha256"])
        self.assertEqual((row["peers"], row["hits"]), (17, [VA]))
        sites = [[109, 13, 1098, 0], [150, 217, 1124, 0], [367, 787, 0, 0]]
        self.assertEqual(row["unwind"]["sites"], sites)
        for key in ("range", "cfa", "cie", "lsda", "sites", "types", "filters"):
            self.assertEqual(row["unwind"][key], row["object_frame"][key])
        fields = row["relocations"]
        cmp = byte_progress.compare(raw, native, fields)
        self.assertEqual(cmp, row["comparison"])
        self.assertTrue(cmp["relocation_qualified"])
        self.assertEqual((cmp["raw_equal_bytes"], cmp["equal_non_relocation_bytes"]),
                         (1040, 1038))
        self.assertFalse(byte_progress.compare(bytes([raw[0]^1])+raw[1:], native, fields)
                         ["relocation_qualified"])
        expected = [
            0x64df480, 0x50a3d90, 0x64df488, 0x457ae0, 0x457af0, 0x64df510,
            0x64df518, 0x64df4a0, 0x64e0ad0, 0x64e0af0, 0x91a380, 0x5b491c0,
            0x64df480, 0x64df508, 0x4ed0440, 0x4ece7e0, 0x57c3920, 0x4ece7e0,
            0x64e0a98, 0x43376d, 0x64df6e8, 0x4ece230, 0x91c2d9, 0x91c2ef,
            0x4ece1f0, 0x64df498, 0x64df498, 0x64df4a0, 0x63f0a50,
        ]
        placed = bytearray(raw)
        for f, binding, dest in zip(fields, row["bindings"], expected, strict=True):
            k = f["offset"]
            self.assertEqual(binding["effective_va"], hex(dest))
            self.assertEqual((f["addend"], f["width"]), (12 if dest == 0x457af0 else -4, 4))
            self.assertEqual(raw[k:k+4], bytes(4))
            struct.pack_into("<i", placed, k, dest-VA-k-4)
            if "literal" in binding:
                literal = bytes.fromhex(binding["literal"])
                self.assertEqual(literal, read(dest, len(literal)))
        self.assertEqual(placed, native)
        self.assertEqual([x["destination"] for x in row["bindings"][8:10]], ["0x1506e40", "0x1507680"])
        table = row["table"]
        self.assertEqual(table["start"], 0x91a380)
        self.assertEqual(read(0x91a380, 24), bytes.fromhex(table["raw"]))
        arms = [0x50d9f40, 0x50d9e6b, 0x50d9e6b, 0x50d9eca, 0x50d9eb0, 0x50d9eff]
        for entry, addr in zip(table["entries"], arms, strict=True):
            k = entry["offset"]
            self.assertEqual(entry["kind"], 2)
            self.assertEqual(VA+entry["addend"]-k, addr)
            self.assertEqual(0x91a380 + struct.unpack("<i", read(0x91a380+k,4))[0], addr)
        self.assertEqual({a for a,x in row["helpers"].items() if x.get("comparison", {}).get("relocation_qualified")},
                         {"0x160bee0", "0x160b3a0", "0x160bcd0", "0x5b491c0", "0x4ece7e0", "0x4ece1f0"})
        self.assertEqual([x["length"] for x in doc["controls"]], [1156, 1154, 1154, 1154])
        for alt in doc["controls"]:
            alternate = blob[alt["offset"]:alt["offset"]+alt["length"]]
            self.assertEqual(digest(alternate), alt["sha256"])
            if len(alternate) == len(native):
                result = byte_progress.compare(alternate, native, alt["relocations"])
                self.assertEqual(result["relocation_qualified"], alt["variant"] in ("slot", "literal"))
        self.assertEqual(doc["controls"][2]["constants"]["1043"], b"invalid signatures (z)".hex())
        self.assertEqual(doc["controls"][3]["symbols"][8], "check_b")
        self.assertEqual(row["bindings"][8]["symbol"], "check_a")


if __name__ == "__main__":
    unittest.main()
