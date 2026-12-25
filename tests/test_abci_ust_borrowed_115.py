"""Replay the three borrowed Ust rows, allocator edges and compiled controls."""
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-node115-abci-ust-borrowed"
ELF = ROOT / "artifacts/node/115/hl-node"
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare
from elf_index import sections

spec = importlib.util.spec_from_file_location(
    "borrowed_ust_cases", PACKET.parent / "RE-009-node115-abci-ust-fields/cases.py")
cases = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cases)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def resolve(start, code, off):
    return start + off + 4 + struct.unpack_from("<i", code, off)[0]


class BorrowedUst115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((PACKET / "records.json").read_bytes())
        cls.units = json.loads((PACKET / "compiler.json").read_bytes())
        cls.blob = (PACKET / "bodies.bin").read_bytes()
        cls.windows = json.loads(
            (ROOT / "research/byte-windows/abci-ust-borrowed.json").read_bytes())["windows"]

    def test_three_disjoint_windows(self):
        self.assertEqual(self.doc["node115"],
                         "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        self.assertEqual(self.doc["compiler_sha256"], sha((PACKET / "compiler.json").read_bytes()))
        for path, digest in self.doc["inputs"].items():
            self.assertEqual(sha((ROOT / path).read_bytes()), digest, path)
        self.assertEqual(len(self.blob), 1311 + 1306)
        self.assertEqual(len(self.windows), 3)
        self.assertEqual([w["start"] for w in self.windows], [0x2414b20, 0x421f360, 0x54a8880])
        for n, (row, w) in enumerate(zip(self.doc["records"], self.windows, strict=True)):
            start = w["start"]
            self.assertEqual(start, cases.PARTITIONS[n][-2])
            self.assertEqual(start, row["start"])
            self.assertEqual(row["callers"]["direct"], start)
            self.assertEqual(w["component"], "abci")
            self.assertNotIn("dependency", w)
            orig = w
            while orig.get("relocations") is None and "prior_candidate" in orig:
                orig = orig["prior_candidate"]
            self.assertEqual(orig["relocations"]["pointer"], ["records", n, "relocations"])
            unit = self.units["base" if n else "key"]
            obj = bytes.fromhex(unit["code"])
            target = bytes.fromhex(row["target"])
            fields = row["relocations"]
            self.assertEqual(fields, unit["relocations"])
            self.assertEqual(len(fields), 32 if n else 33)
            self.assertEqual(w["end"], start + len(target))
            self.assertEqual(orig["source"]["offset"], 1311 if n else 0)
            self.assertEqual(orig["source"]["length"], 1306 if n else 1311)
            i = orig["source"]["offset"]
            self.assertEqual(obj, self.blob[i:i+orig["source"]["length"]])
            self.assertEqual(sha(obj), orig["source"]["body_sha256"])
            self.assertEqual(sha(target), w["target_body_sha256"])
            self.assertEqual(compare(obj, target, fields), row["comparison"])
            self.assertEqual(row["comparison"]["equal_non_relocation_bytes"], 1178 if n else 1179)
            self.assertTrue(row["comparison"]["relocation_qualified"])
            fr = row["frame"]
            fde = bytearray.fromhex(unit["fde"])
            self.assertIsNone(fr["lsda"])
            self.assertEqual(len(fde), 80)
            struct.pack_into("<Ii", fde, 4, fr["fde"]+4-fr["cie"], start-fr["fde"]-8)
            self.assertEqual(fde.hex(), row["placed_fde"])
            for slot, link, (role, dest) in zip(fields, row["bindings"],
                                                 cases.expected(n, False), strict=True):
                off = slot["offset"]
                self.assertEqual((slot["width"], slot["addend"]), (4, -4))
                self.assertEqual(obj[off:off+4], bytes(4))
                self.assertEqual(link["offset"], off)
                self.assertEqual(link["destination"], dest)
                self.assertEqual(resolve(start, target, off), dest)
                if isinstance(role, bytes):
                    self.assertEqual(slot["literal"].encode(), role)
                    self.assertEqual(slot["kind"], 2)
                else:
                    self.assertIn(role + "17h", slot["symbol"])
                    self.assertEqual(slot["kind"], 4)

    def test_negative_controls(self):
        for mode, offsets in (("plain", [1197, 1201, 1202]), ("plain-key", [1212, 1216, 1217]),
                              ("marker", [0x327, 0x4d6]), ("literal", [])):
            part = int(mode != "plain-key")
            target = bytes.fromhex(self.doc["records"][part]["target"])
            variant = self.units[mode]
            obj = bytes.fromhex(variant["code"])
            report = compare(obj, target, variant["relocations"])
            self.assertEqual(report["non_relocation_difference_offsets"], offsets)
            if mode == "marker":
                self.assertTrue(all(target[i] == 0xc3 and obj[i] == 0xc2 for i in offsets))
        base = self.units["base"]
        literal = self.units["literal"]
        self.assertEqual(base["code"], literal["code"])
        self.assertEqual([r["literal"] for r in literal["relocations"] if r["kind"] == 2],
                         ["ln", "R", "C", "P", "t", "Time", "no", "f", "q"])
        row = self.doc["records"][1]
        fields = row["relocations"]
        obj = bytes.fromhex(base["code"])
        wrong = bytearray.fromhex(row["target"])
        first = row["bindings"][0]
        wrong[first["offset"]] ^= 1
        self.assertTrue(compare(obj, wrong, fields)["relocation_qualified"])
        self.assertNotEqual(resolve(row["start"], wrong, first["offset"]), first["destination"])
        wrong[row["growth"]["result_check"] - row["start"]] ^= 1
        self.assertFalse(compare(obj, wrong, fields)["relocation_qualified"])
        with self.assertRaises(ValueError):
            compare(obj, wrong, fields + [fields[0]])
        with self.assertRaises(ValueError):
            compare(obj[:-1], wrong, fields)

    def test_same_shape_different_growth_destinations(self):
        first, second = self.doc["records"][1:]
        self.assertEqual(first["source_body_sha256"], second["source_body_sha256"])
        self.assertNotEqual(first["target_body_sha256"], second["target_body_sha256"])
        # Redirect just one call to the other copy's valid 233-byte helper.
        # It must survive the byte mask and fail exact endpoint selection.
        link, = [r for r in first["bindings"] if r["role"] == "finish_grow"]
        other, = [r for r in second["bindings"] if r["role"] == "finish_grow"]
        self.assertEqual((link["destination"], other["destination"]), (0x43bd550, 0x5963650))
        off = link["offset"]
        wrong = bytearray.fromhex(first["target"])
        struct.pack_into("<i", wrong, off, other["destination"] - first["start"] - off - 4)
        src = bytes.fromhex(self.units["base"]["code"])
        self.assertTrue(compare(src, wrong, first["relocations"])["relocation_qualified"])
        self.assertNotEqual(resolve(first["start"], wrong, off), link["destination"])
        self.assertEqual(resolve(first["start"], wrong, off), other["destination"])

    @unittest.skipUnless(ELF.is_file(), "node #115 unavailable")
    def test_target_and_allocator_edges(self):
        image = ELF.read_bytes()
        self.assertEqual(sha(image), self.doc["node115"])
        mapped = [s for s in sections(image) if s["flags"] & 2 and s["type"] != 8]

        def read(addr, size):
            s, = [s for s in mapped
                  if 0 <= addr - s["address"] <= s["size"] - size]
            at = s["offset"] + addr - s["address"]
            return image[at:at+size]

        dyn, = [s for s in mapped if s["name"] == ".rela.dyn"]
        relative = {addr: add for addr, typ, add in
                    struct.iter_unpack("<QQq", read(dyn["address"], dyn["size"])) if typ == 8}
        for n, row in enumerate(self.doc["records"]):
            unit = self.units["base" if n else "key"]
            self.assertEqual(read(row["start"], row["end"] - row["start"]).hex(), row["target"])
            self.assertEqual(read(row["frame"]["fde"], 80).hex(), row["placed_fde"])
            self.assertEqual(read(row["frame"]["cie"], len(bytes.fromhex(unit["cie"]))).hex(),
                             unit["cie"])
            growth = row["growth"]
            self.assertEqual(read(growth["result_check"], 6), bytes.fromhex("807c24100074"))
            for site in growth["markers"]:
                self.assertEqual(read(site - 5, 5), b"\xbf\xc3\x00\x00\x00")
            for binding, slot in zip(row["bindings"], row["relocations"], strict=True):
                addr = binding["destination"]
                if slot["kind"] == 2:
                    expected = slot["literal"].encode()
                    self.assertEqual(read(addr, len(expected)), expected)
                    continue
                name = binding["role"]
                item = row["helpers"][name]
                helper = unit["helpers"][slot["symbol"]]
                code = bytes.fromhex(helper["code"])
                body = read(addr, item["target_bytes"])
                self.assertEqual(sha(body), item["target_sha256"])
                self.assertEqual(sha(code), item["source_sha256"])
                if name not in ("finish_grow", "do_reserve_and_handle", "convert"):
                    continue
                self.assertTrue(compare(code, body, helper["relocations"])["relocation_qualified"])
                for edge, rel in zip(item.get("edges", []), helper["relocations"], strict=True):
                    va = resolve(addr, body, rel["offset"])
                    self.assertEqual(edge["reference"], va)
                    if rel["kind"] == 9:
                        self.assertEqual(relative[va], edge["resolved"])
                    else:
                        self.assertEqual((rel["kind"], va), (4, cases.BORROW[n][8]))
