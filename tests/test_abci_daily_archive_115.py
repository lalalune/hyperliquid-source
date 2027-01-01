"""Replay the #115 daily archive and arguments comparison without compiling Rust."""
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp
import unwind_compare_115 as uw

PACKET = ROOT / "research/work-items/RE-009-node115-abci-daily-archive"
SHARD = ROOT / "research/byte-windows/abci-daily-archive.json"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


class DailyArchive115(unittest.TestCase):
    def test_complete_objects_and_operands(self):
        doc = json.loads((PACKET / "census.json").read_bytes())
        self.assertEqual(doc["target_sha256"], SHA)
        node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        self.assertEqual(bp.digest(node), SHA)
        elf = uw.Image(node, uw.TARGET_NAMES)

        def read(section, va, n):
            section = elf.secs[section]
            off = section["offset"] + va - section["address"]
            return node[off:off+n]

        windows = json.loads(SHARD.read_bytes())["windows"]
        self.assertEqual([w.get("dependency") for w in windows], [None, "rust-alloc"])
        raw = (PACKET / "bodies.bin").read_bytes()
        self.assertEqual(len(raw), 4350+920)
        expected = [(0x38C40F0, 4350, 127, 3842, 34), (0x3D71A60, 920, 12, 872, 3)]
        for i, ((start, n, count, exact, sites), w, r) in enumerate(
                zip(expected, windows, doc["records"], strict=True)):
            with self.subTest(start=hex(start)):
                self.assertEqual((w["start"], w["end"]), (start, start+n))
                self.assertEqual((r["start"], r["end"]), (start, start+n))
                pkt_ev = str((PACKET / "census.json").relative_to(ROOT))
                orig = w
                while orig["evidence"] != pkt_ev and "prior_candidate" in orig:
                    orig = orig["prior_candidate"]
                self.assertEqual(orig["evidence"], pkt_ev)
                self.assertEqual(orig["relocations"]["pointer"], ["records", i, "relocations"])
                self.assertEqual(elf.fdes[start], r["fde"])
                self.assertEqual(r["source_offset"], orig["source"]["offset"])
                body = raw[r["source_offset"]:r["source_offset"]+n]
                native = read(".text", start, n)
                self.assertEqual(bp.digest(native), w["target_body_sha256"])
                self.assertEqual(bp.digest(body), orig["source"]["body_sha256"])
                rels = r["relocations"]
                self.assertEqual(len(rels), count)
                diff = bp.compare(body, native, rels)
                self.assertEqual(diff, r["comparison"])
                self.assertTrue(diff["relocation_qualified"])
                self.assertEqual(diff["equal_non_relocation_bytes"], exact)
                before = bytearray(body)
                before[0] ^= 1
                self.assertFalse(bp.compare(before, native, rels)["relocation_qualified"])
                for row, link in zip(rels, r["bindings"], strict=True):
                    at = row["offset"]
                    destination = int(link["destination"], 16)
                    self.assertEqual(body[at:at+4], bytes(4))
                    self.assertEqual(start+at+4+struct.unpack_from("<i", native, at)[0], destination)
                    if row["kind"] == 9:
                        address = int(link["relative"], 16)
                        self.assertEqual(elf.slots[destination], elf.names.get(address, hex(address)))
                frame = json.loads(json.dumps(elf.frame(start), default=bytes.hex, sort_keys=True))
                self.assertEqual(frame, r["target_unwind"])
                self.assertEqual(len(frame["sites"]), sites)
                for key in (*uw.FIELDS, "sites", "filters"):
                    self.assertEqual(frame[key], r["source_unwind"][key])
        first, second = doc["records"]
        calls = {link["site"]: link for link in first["bindings"]}
        self.assertEqual(calls["0x38c4985"]["symbol"], second["name"])
        self.assertEqual(calls["0x38c49be"]["destination"], "0x15b0450")
        self.assertIn("Quoter4join", calls["0x38c49be"]["symbol"])
        self.assertEqual(first["data"]["0x646e830"]["string"], "TAR_COMPLETE")
        self.assertEqual(first["data"]["0x646e840"]["target"], ["l1/src/abci/engine.rs", 514, 35])
        program = b'\x0e--exclude="**/\xc0\x01"\0'
        self.assertEqual(read(".rodata", 0x44CA79, len(program)), program)
        self.assertEqual(first["data"]["0x44ca79"]["bytes"], program.hex())
        self.assertEqual(doc["unquoted"]["body_sha256"], first["source_body_sha256"])
        self.assertNotEqual(doc["unquoted"]["program"], program.hex())


if __name__ == "__main__":
    unittest.main()
