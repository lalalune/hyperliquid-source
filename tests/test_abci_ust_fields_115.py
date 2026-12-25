"""Replay the buffered Ust rows. The full packet also rebuilds and checks ELF metadata."""
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-node115-abci-ust-fields"
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare
from elf_index import sections

spec = importlib.util.spec_from_file_location("ust_field_cases", PACKET / "cases.py")
cases = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cases)


def sha(b):
    return hashlib.sha256(b).hexdigest()


class UstFields115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((PACKET / "records.json").read_bytes())
        cls.compiler = json.loads((PACKET / "compiler.json").read_bytes())
        cls.bodies = (PACKET / "bodies.bin").read_bytes()
        cls.windows = json.loads((ROOT / "research/byte-windows/abci-ust-fields.json").read_bytes())["windows"]

    def test_source_and_bindings(self):
        self.assertEqual(self.doc["node115"], "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        self.assertEqual(self.doc["compiler_sha256"], sha((PACKET / "compiler.json").read_bytes()))
        for path, digest in self.doc["inputs"].items():
            self.assertEqual(sha((ROOT / path).read_bytes()), digest, path)
        self.assertEqual(len(self.bodies), 3634)
        self.assertEqual(len(self.windows), 3)
        for n, (row, win) in enumerate(zip(self.doc["records"], self.windows, strict=True)):
            start = cases.PARTITIONS[n][-1]
            target = bytes.fromhex(row["target"])
            obj = self.compiler["key" if n == 0 else "base"]
            source = bytes.fromhex(obj["code"])
            self.assertEqual(row["start"], start)
            self.assertEqual(win["start"], start)
            self.assertEqual(win["end"], start + len(target))
            self.assertEqual(win["component"], "abci")
            self.assertNotIn("dependency", win)
            orig = win
            while orig.get("relocations") is None and "prior_candidate" in orig:
                orig = orig["prior_candidate"]
            self.assertEqual(orig["relocations"]["pointer"], ["records", n, "relocations"])
            offset = orig["source"]["offset"]
            self.assertEqual(source, self.bodies[offset:offset+orig["source"]["length"]])
            self.assertEqual(sha(source), orig["source"]["body_sha256"])
            self.assertEqual(sha(target), win["target_body_sha256"])
            self.assertEqual(row["relocations"], obj["relocations"])
            self.assertEqual(row["comparison"], compare(source, target, obj["relocations"]))
            self.assertEqual(row["comparison"]["equal_non_relocation_bytes"], 1700 if n == 0 else 1690)
            for slot, binding, (role, address) in zip(obj["relocations"], row["bindings"],
                                                        cases.expected(n, True), strict=True):
                i = slot["offset"]
                self.assertEqual(slot["addend"], -4)
                self.assertEqual(slot["width"], 4)
                self.assertEqual(source[i:i+4], bytes(4))
                self.assertEqual(binding["destination"], address)
                self.assertEqual(start + i + 4 + struct.unpack_from("<i", target, i)[0], address)
                if isinstance(role, bytes):
                    self.assertEqual(slot["literal"].encode(), role)
                    self.assertEqual(slot["kind"], 2)
                else:
                    self.assertIn(role + "17h", slot["symbol"])
                    self.assertEqual(slot["kind"], 4)
            frame = bytearray.fromhex(obj["fde"])
            fde = row["frame"]["fde"]
            struct.pack_into("<Ii", frame, 4, fde+4-row["frame"]["cie"], start-fde-8)
            self.assertEqual(frame.hex(), row["placed_fde"])
            for table in row["enums"]["abstraction"]:
                self.assertEqual("".join(x["tag"] for x in table["entries"]), "eizup")
                for entry in table["entries"]:
                    self.assertEqual(table["table"] + entry["displacement"], entry["arm"])
            self.assertEqual(set(row["enums"]["literals"]), {"s", "v"})

    def test_compiled_negative_controls(self):
        base, immediate, literal = (self.compiler[k] for k in ("base", "control", "literal"))
        target = bytes.fromhex(self.doc["records"][1]["target"])
        diff = compare(bytes.fromhex(immediate["code"]), target, immediate["relocations"])
        self.assertEqual(len(diff["non_relocation_difference_offsets"]), 2)
        self.assertEqual(base["code"], literal["code"])
        self.assertEqual([r["literal"] for r in literal["relocations"] if r["kind"] == 2],
                         ["Time", "q"])
        wrong = bytearray(target)
        wrong[0] ^= 1
        self.assertFalse(compare(bytes.fromhex(base["code"]), wrong, base["relocations"])["relocation_qualified"])
        with self.assertRaises(ValueError):
            compare(bytes.fromhex(base["code"]), target, base["relocations"] * 2)

    @unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").is_file(), "node #115 unavailable")
    def test_against_pinned_elf(self):
        elf = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        self.assertEqual(sha(elf), self.doc["node115"])
        text, = [x for x in sections(elf) if x["name"] == ".text"]
        for row in self.doc["records"]:
            i = row["start"] - text["address"] + text["offset"]
            self.assertEqual(elf[i:i+row["end"]-row["start"]], bytes.fromhex(row["target"]))
