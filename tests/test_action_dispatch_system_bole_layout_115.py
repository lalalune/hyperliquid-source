"""RE-010 arm 56. Guard against accepting the old frame or wrong linked operands."""
import importlib.util
import json
from pathlib import Path
import unittest

HERE = Path(__file__).resolve().parents[1] / "research/work-items/RE-010-node115-system-bole-layout"
SPEC = importlib.util.spec_from_file_location("system_bole_115", HERE / "verify.py")
proof = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(proof)


class SystemBoleLayout(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        raw = bytes.fromhex((HERE / "rebuilt.hex").read_text(encoding='utf-8'))
        cls.samples = {}
        with proof.d.NODE.open("rb") as node:
            for row in json.loads((HERE / "records.json").read_text(encoding='utf-8'))["records"]:
                off, size = row["source_offset"], row["length"]
                node.seek(row["file_offset"])
                cls.samples[row["family"]] = (
                    row["crate"], row["family"], raw[off:off+size], node.read(size), row["relocations"])

    def test_complete_fdes(self):
        proof.verify()
        results = [proof.check(*args) for args in self.samples.values()]
        self.assertEqual(len(results), 3)
        self.assertEqual(sum(m["equal_non_relocation_bytes"] for m in results), 1876)

    def test_destinations_and_masks(self):
        checked = 0
        for crate, family, source, target, refs in self.samples.values():
            for i, ref in enumerate(refs):
                mutated = bytearray(target)
                mutated[ref["offset"]] ^= 1
                self.assertTrue(proof.d.compare(source, mutated, refs)["relocation_qualified"])
                with self.assertRaisesRegex(ValueError, "linked body"):
                    proof.check(crate, family, source, mutated, refs)
                wrong = refs.copy()
                wrong[i] = dict(ref, offset=ref["offset"] + 1)
                with self.assertRaisesRegex(ValueError, "relocation"):
                    proof.check(crate, family, source, target, wrong)
                checked += 1
        self.assertEqual(checked, 16)

    def test_frames_stores_and_extent(self):
        for crate, family, source, target, refs in self.samples.values():
            for pos in ((13, 0x45d) if family == "central" else (4, 0x66)):
                mutated = bytearray(source)
                mutated[pos] ^= 1
                with self.assertRaisesRegex(ValueError, "frame|padding store"):
                    proof.check(crate, family, mutated, target, refs)
            with self.assertRaisesRegex(ValueError, "extent"):
                proof.check(crate, family, source[:-1], target, refs)

    def test_direct_and_timed_use_distinct_callees(self):
        crate, family, source, target, refs = self.samples["timed"]
        self.assertEqual(source, self.samples["direct"][2])
        with self.assertRaisesRegex(ValueError, "relocation"):
            proof.check(crate, family, source, target, self.samples["direct"][-1])
