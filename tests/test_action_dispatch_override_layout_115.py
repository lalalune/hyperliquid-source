"""RE-010 #3924. Both full Rust bodies and all resolver operands on #115."""
from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import unittest

HERE = Path(__file__).resolve().parents[1] / "research/work-items/RE-010-node115-override-layout"
SPEC = importlib.util.spec_from_file_location("override_115", HERE / "verify.py")
proof = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(proof)


class OverrideLayout(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        rows = json.loads((HERE / "records.json").read_text(encoding='utf-8'))["records"]
        code = bytes.fromhex((HERE / "rebuilt.hex").read_text(encoding='utf-8'))
        cls.samples = []
        with proof.d.NODE.open("rb") as node:
            for row in rows:
                off, size = row["source_offset"], row["length"]
                node.seek(row["file_offset"])
                cls.samples.append((row["start"], code[off:off+size], node.read(size),
                                    row["relocations"], rows[1]["symbol"]))

    def test_exact_fdes_and_ring_binding(self):
        proof.verify()
        stats = [proof.check(*args) for args in self.samples]
        self.assertEqual([x["equal_non_relocation_bytes"] for x in stats], [729, 457])

    def test_relocation_masks_and_destinations(self):
        for start, source, target, refs, search in self.samples:
            for i, ref in enumerate(refs):
                mutated = bytearray(target)
                mutated[ref["offset"]] ^= 1
                self.assertTrue(proof.d.compare(source, mutated, refs)["relocation_qualified"])
                with self.assertRaisesRegex(ValueError, "placed body"):
                    proof.check(start, source, mutated, refs, search)
                for key in ("kind", "width", "addend", "offset", "symbol"):
                    wrong = deepcopy(refs)
                    wrong[i][key] += "x" if key == "symbol" else 1
                    with self.assertRaisesRegex(ValueError, "relocation"):
                        proof.check(start, source, target, wrong, search)

    def test_extent_and_unmasked_bytes(self):
        start, source, target, refs, search = self.samples[0]
        with self.assertRaisesRegex(ValueError, "extent"):
            proof.check(start, source[:728], target, refs, search)
        for offset in (0x28, 0x133, 0x21a, 0x275, 0x2d0):
            changed = bytearray(target)
            changed[offset] ^= 1
            with self.assertRaisesRegex(ValueError, "placed body"):
                proof.check(start, source, changed, refs, search)
