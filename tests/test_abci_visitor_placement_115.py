"""RE-009, issue #3923. Verify all ABCI expected-type placements and controls."""
import importlib.util
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import byte_progress

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-009-node115-abci-visitor-placement"
spec = importlib.util.spec_from_file_location("visitor_placement", PACKET / "verify.py")
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)


class VisitorPlacement(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.record = json.loads((PACKET / "records.json").read_bytes())
        cls.source = (PACKET / "source.bin").read_bytes()
        cls.linked = (PACKET / "linked.bin").read_bytes()

    def test_all_fdes_and_original_candidates(self):
        probe.verify()
        registry = byte_progress.load_registry(probe.ROOT)
        import sys
        sys.path.append(str(probe.ROOT / "research/work-items/RE-001-node115-function-owners"))
        from moved import restore  # owners as when the packet was built
        rows = {r["start"]: r for r in restore(registry["windows"]) if r["component"] == "abci"}
        for r in self.record["records"]:
            w = rows[r["start"]]
            self.assertEqual(w["source"]["offset"], r["offset"])
            self.assertEqual(w["source"]["body_sha256"], r["linked_sha256"])
            self.assertEqual(w["prior_candidate"]["source"]["body_sha256"],
                             self.record["units"][r["text"]]["sha256"])
            self.assertIsNone(w["relocations"])
        self.assertEqual((self.record["raw_before"], len(self.linked)), (757, 900))

    def test_reject_plural_and_long_form(self):
        text = "struct LtHash"
        pool = b"struct LtHashesstruct LtHash with 3 elements"
        self.assertEqual(probe.candidates(pool, 0, text), [])
        self.assertEqual(probe.candidates(pool + text.encode(), 10, text), [10 + len(pool)])

    def test_missing_extra_or_corrupt_inputs(self):
        units = self.record["units"]
        pool = b"".join(text.encode() for text in probe.GROUPS)
        self.assertEqual(len(probe.predict(pool, 0, units, self.source)), 36)
        for bad in (pool[1:], pool + b"enum QuorumStatus"):
            with self.assertRaisesRegex(ValueError, "ambiguous pool"):
                probe.predict(bad, 0, units, self.source)
        with self.assertRaisesRegex(ValueError, "source hash"):
            probe.predict(pool, 0, units, bytes(len(self.source)))
        with self.assertRaisesRegex(ValueError, "unit inventory"):
            probe.predict(pool, 0, units, self.source[:-1])

    def test_wrong_copy_changes_raw_match(self):
        damaged = 0
        for r in self.record["records"]:
            if len(r["candidates"]) == 1:
                continue
            wrong = next(addr for addr in r["candidates"] if addr != r["destination"])
            off = r["offset"]
            actual = self.linked[off:off+25]
            other = bytearray(actual)
            other[14:18] = (wrong-r["start"]-18).to_bytes(4, "little", signed=True)
            relocs = self.record["units"][r["text"]]["relocations"]
            self.assertTrue(probe.compare(other, actual, relocs)["relocation_qualified"])
            self.assertNotEqual(other, actual)
            damaged += 1
        self.assertEqual(damaged, 12)
