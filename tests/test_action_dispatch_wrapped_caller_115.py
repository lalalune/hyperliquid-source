"""RE-010 #3924. Wrapped caller text, unwind records and every operand."""
from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import unittest

HERE = Path(__file__).resolve().parents[1] / "research/work-items/RE-010-node115-wrapped-action-caller"
SPEC = importlib.util.spec_from_file_location("wrapped_caller_115", HERE / "verify.py")
proof = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(proof)


class WrappedCaller(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.body = bytes.fromhex((HERE / "rebuilt.hex").read_text(encoding='utf-8'))
        record = json.loads((HERE / "records.json").read_text(encoding='utf-8'))
        cls.meta = record["object"]
        with proof.d.NODE.open("rb") as node:
            node.seek(record["file_offset"])
            cls.target = node.read(1395)

    def test_complete_comparison(self):
        proof.verify()
        stats = proof.compare(self.body, self.meta, self.target)
        self.assertEqual((stats["raw_equal_bytes"], stats["equal_non_relocation_bytes"]), (1340, 1339))

    def test_fields_and_bindings(self):
        for i, ref in enumerate(self.meta["relocations"]):
            damaged = bytearray(self.target)
            damaged[ref["offset"]] ^= 1
            # The mask alone accepts this change. Placement must reject it.
            self.assertTrue(proof.d.compare(self.body, damaged, self.meta["relocations"])["relocation_qualified"])
            with self.assertRaisesRegex(ValueError, "placed text"):
                proof.compare(self.body, self.meta, damaged)
            for key in ("offset", "addend", "kind", "width", "symbol"):
                bad = deepcopy(self.meta)
                bad["relocations"][i][key] = "unrelated" if key == "symbol" else ref[key] + 1
                with self.assertRaisesRegex(ValueError, "field|symbol"):
                    proof.compare(self.body, bad, self.target)

    def test_every_other_byte(self):
        fields = {p for r in self.meta["relocations"] for p in range(r["offset"], r["offset"] + 4)}
        for offset in set(range(len(self.target))) - fields:
            damaged = bytearray(self.target)
            damaged[offset] ^= 1
            with self.assertRaisesRegex(ValueError, "placed text"):
                proof.compare(self.body, self.meta, damaged)
        with self.assertRaisesRegex(ValueError, "extent"):
            proof.compare(self.body[:-1], self.meta, self.target)

    def test_unwind_and_location(self):
        node = proof.d.read_target(proof.d.NODE.read_bytes())
        for field in ("object_fde", "lsda", "location"):
            bad = deepcopy(self.meta)
            if field == "location":
                bad[field][1] += 1
            else:
                bad[field] = bad[field][:-2] + "ff"
            with self.assertRaisesRegex(ValueError, "frame|table|location"):
                proof.metadata(node, bad)


if __name__ == "__main__":
    unittest.main()
