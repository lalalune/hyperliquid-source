"""Static #115 controls for the Hip3 RegisterAssetRequest content serializers."""
from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-005-i3912-asset-neighbors"
spec = importlib.util.spec_from_file_location("asset_neighbors_115", PACKET / "neighbors.py")
proof = importlib.util.module_from_spec(spec)
spec.loader.exec_module(proof)
sys.path.insert(0, str(PACKET))
try:
    import owners
finally:
    sys.path.pop(0)


class AssetNeighbors115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = proof.readers.Image()
        cls.doc = json.loads((PACKET / "records.json").read_bytes())
        cls.models = cls.doc["models"]
        cls.owner_doc = json.loads((PACKET / "owners.json").read_bytes())
        cls.refs = proof.witnesses(cls.image)

    def test_complete_replay(self):
        data, raw, placed = proof.audit(self.models, self.image)
        self.assertEqual(data, self.doc)
        self.assertEqual(raw, (PACKET / "unplaced.bin").read_bytes())
        self.assertEqual(placed, (PACKET / "placed.bin").read_bytes())
        self.assertEqual((len(raw), len(placed)), (3282, 3282))
        for record, totals in zip(data["records"], ((1413, 1405), (1540, 1533))):
            self.assertEqual((record["raw_equal"], record["fixed_equal"]), totals)
            self.assertEqual(record["target_sha256"], record["placed_sha256"])
            self.assertNotEqual(record["target_sha256"], record["unplaced_sha256"])

    def test_placement_ignores_both_subjects(self):
        starts = [(s, e) for s, e, *_ in proof.CASES.values()]
        read = self.image.read

        def checked(address, n, section=None):
            if any(address < b and a < address + n for a, b in starts):
                self.fail("placement read the measured code")
            return read(address, n, section)

        self.image.read = checked
        try:
            witnesses = proof.witnesses(self.image)
            result = b"".join(proof.place(self.models[k], k, witnesses)[0] for k in proof.CASES)
            self.assertEqual(result, (PACKET / "placed.bin").read_bytes())
        finally:
            self.image.read = read

    def test_all_fixed_bytes_and_shifted_operands(self):
        for name, m in self.models.items():
            start = proof.CASES[name][0]
            target = proof.func(self.image, start)
            matching, _ = proof.place(m, name, self.refs)
            fields = {f["offset"]+i for f in m["elf"]["rela"] for i in range(4)}
            self.assertEqual(len(fields), 43*4)
            for offset in set(range(len(target))) - fields:
                bad = bytearray(target)
                bad[offset] ^= 1
                self.assertFalse(proof.readers.maps.same(m, bad))
            for f in m["elf"]["rela"]:
                at = f["offset"]
                bad = bytearray(target)
                struct.pack_into("<i", bad, at, proof.word(target, at)+1)
                self.assertTrue(proof.readers.maps.same(m, bad))
                self.assertNotEqual(matching, bad)
            for bad in (target[:-1], target+b"\0"):
                self.assertFalse(proof.readers.maps.same(m, bad))

    def test_rejects_forged_elf(self):
        for name, m in self.models.items():
            for tag, value in (("kind", 1), ("offset", 15), ("width", 8), ("addend", 0)):
                bad = deepcopy(m)
                bad["elf"]["rela"][0][tag] = value
                with self.assertRaises(ValueError):
                    proof.place(bad, name, self.refs)
            bad = deepcopy(m)
            bad["elf"]["rela"].pop()
            with self.assertRaises(ValueError):
                proof.place(bad, name, self.refs)
            bad = deepcopy(m)
            body = bytearray.fromhex(bad["body"])
            body[bad["fields"][0]["offset"]] = 1
            bad["body"], bad["elf"]["body_sha256"] = body.hex(), proof.digest(body)
            with self.assertRaises(ValueError):
                proof.place(bad, name, self.refs)

    def test_rejects_other_callee_or_literal(self):
        for name, m in self.models.items():
            start = proof.CASES[name][0]
            target = proof.func(self.image, start)
            margin = proof.MARGIN
            if name == "json":
                margin = "JSON " + margin
            # Alternate real addresses, including a duplicate literal in another pool.
            for key, other in ((margin, 0x45a5850 if name == "rmp" else 0x45a8050),
                               (proof.DROP+" loops", 0x46ecd10),
                               ("literal onlyIsolated", 0x924b38), ("_Unwind_Resume", 0x63f0a51)):
                changed = deepcopy(self.refs)
                changed[key]["address"] = other
                self.assertNotEqual(proof.place(m, name, changed)[0], target)
            invalid = deepcopy(m)
            copy = next(iter(invalid["copies"].values()))
            copy[1] ^= 1
            with self.assertRaises(ValueError):
                proof.place(invalid, name, self.refs)

    def test_all_exception_table_bytes_and_frame_controls(self):
        for fmt, m in self.models.items():
            for key in ("lsda", "cie", "fde"):
                altered = deepcopy(m)
                record = altered if key == "lsda" else altered["elf"]
                original = bytes.fromhex(record[key])
                for i in range(len(original)):
                    bad = bytearray(original)
                    bad[i] ^= 1
                    record[key] = bad.hex()
                    with self.assertRaises(ValueError):
                        proof.unwind(self.image, fmt, altered)

    def test_unregistered_candidate_sources(self):
        for placed in (False, True):
            candidate = proof.candidate(self.doc, placed)
            self.assertEqual(len(candidate["windows"]), 2)
            for entry in candidate["windows"]:
                source = entry["source"]
                blob = (ROOT / source["path"]).read_bytes()
                at, n = source["offset"], source["length"]
                self.assertEqual(n, entry["end"]-entry["start"])
                self.assertEqual(proof.digest(blob[at:at+n]), source["body_sha256"])
                self.assertEqual("relocations" in entry, not placed)
                if not placed:
                    rows = self.doc
                    for key in entry["relocations"]["pointer"]:
                        rows = rows[key]
                    self.assertEqual(len(rows), 43)

    def test_alternate_owners(self):
        doc, placed = owners.audit(self.owner_doc["models"], self.image)
        self.assertEqual(doc, self.owner_doc)
        self.assertEqual(placed, (PACKET / "name-placed.bin").read_bytes())
        self.assertEqual(bytes.fromhex(doc["models"]["parse"]["body"]), (PACKET / "name-unplaced.bin").read_bytes())
        for mode in (False, True):
            row, = owners.candidate(doc, mode)["windows"]
            self.assertEqual((row["start"], row["component"]), (0x44b7020, "action-dispatch"))
            self.assertEqual("relocations" in row, not mode)
        # These calls are never charged as additional action-wire windows.
        for name, calls, expected in (("perp", 14, (110, 44)), ("spot", 26, (220, 88))):
            row = doc["records"][name]
            self.assertNotEqual(row["end"]-row["start"], row["source_length"])
            self.assertEqual((row["proof"]["normal"], row["proof"]["errors"]), expected)
            self.assertEqual(sum(len(r["sites"]) for r in doc["xrefs"][name].values()), calls)

    def test_no_parser_placement_read(self):
        m = self.owner_doc["models"]["parse"]
        read = self.image.read

        def guarded(address, n, section=None):
            if address < 0x44b76d8 and address + n > 0x44b7020:
                self.fail("disjoint placement read the parser")
            return read(address, n, section)

        self.image.read = guarded
        try:
            placed, refs = owners.parser_place(self.image, m)
        finally:
            self.image.read = read
        self.assertEqual(placed, proof.func(self.image, 0x44b7020))
        self.assertEqual(len(refs), 33)

    def test_corrupt_parser_and_operand_bytes(self):
        m = self.owner_doc["models"]["parse"]
        target = proof.func(self.image, 0x44b7020)
        placed = (PACKET / "name-placed.bin").read_bytes()
        operands = {f["offset"]+j for f in m["fields"] for j in range(4)}
        self.assertEqual(len(target)-len(operands), 1588)
        for i in range(len(target)):
            changed = bytearray(target)
            changed[i] ^= 1
            self.assertEqual(proof.readers.maps.same(m, changed), i in operands)
            self.assertNotEqual(placed, changed)
        for caller in owners.ROUTES:
            for i in (0x100, 0x18d, 0x1bd, 0x1c8):
                bad = bytearray(proof.func(self.image, caller))
                bad[i] ^= 1
                with self.assertRaises(ValueError):
                    owners.route(bad, caller)
        for key in ("lsda", "cie", "fde"):
            corrupt = deepcopy(m)
            data = corrupt if key == "lsda" else corrupt["unwind"]
            original = bytes.fromhex(data[key])
            for i in range(len(original)):
                changed = bytearray(original)
                changed[i] ^= 1
                data[key] = changed.hex()
                with self.assertRaises(ValueError):
                    owners.parser_unwind(self.image, corrupt, self.owner_doc["records"]["parse"])

    def test_cursor_length_guard_references_and_unwind(self):
        for name, stride in (("perp", 288), ("spot", 296)):
            info = self.owner_doc["records"][name]
            obj = self.owner_doc["models"][name]
            src = bytes.fromhex(obj["body"])
            start = info["start"]
            target = proof.func(self.image, start)
            decode = owners.participants.decode
            for row in obj["fields"]:
                bad = deepcopy(obj["fields"])
                bad[obj["fields"].index(row)]["addend"] = 0
                with self.assertRaises(ValueError):
                    decode(src, stride, 0, bad)
            for site in info["proof"]["target"]["sites"]:
                data = bytearray(target)
                data[site + (1 if data[site] == 0xe8 else 2)] ^= 1
                with self.assertRaises(ValueError):
                    decode(data, stride, start, None)
            data = bytearray(target)
            data[0x1a] ^= 1
            with self.assertRaises(ValueError):
                decode(data, stride, start, None)
            # Keep the shift instruction valid and change its amount from five to four.
            data = bytearray(target)
            scale = data.index(b"\x49\xc1\xe4\x05")
            data[scale+3] = 4
            with self.assertRaises(ValueError):
                owners.participants.compare(data, src, start, stride, obj["fields"], info["rows"], info["source_rows"])
            corrupt = deepcopy(info["rows"])
            corrupt[1][2] += 1
            with self.assertRaises(ValueError):
                owners.participants.compare(target, src, start, stride, obj["fields"], corrupt, info["source_rows"])


if __name__ == "__main__":
    unittest.main()
