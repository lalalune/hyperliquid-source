import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3914-l1-shared-drops-and-cmp-wave1"


def load_verify():
    spec = importlib.util.spec_from_file_location("i3914_l1_w1", PACKET / "verify.py")
    if spec is None or spec.loader is None:
        raise RuntimeError("Failed to load verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class L1SharedDropsAndCmpWave1Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_verify()
        cls.bodies, cls.rec, cls.delta = cls.mod.build_packet(
            ROOT, double_build=False, run_rust_tests=True
        )
        cls.rec_bytes = (json.dumps(cls.rec, indent=2) + "\n").encode("utf-8")

    def test_committed_artifacts_match_fresh_double_build(self):
        self.assertEqual((PACKET / "bodies.bin").read_bytes(), self.bodies)
        self.assertEqual((PACKET / "records.json").read_bytes(), self.rec_bytes)
        s = self.rec["summary"]
        self.assertEqual(s["fdes_matched"], 8)
        self.assertEqual(s["l1_shared_fdes"], 7)
        self.assertEqual(s["action_wire_fdes"], 1)
        self.assertEqual(s["raw_equal_fdes"], 3)
        self.assertEqual(s["total_bytes"], 583)
        self.assertEqual(s["non_reloc_mismatch_bytes"], 0)
        self.assertEqual(s["placed_relocations"], 11)
        self.assertEqual(s["surviving_relocations"], 7)

    def test_negative_controls_all_rejected(self):
        nc = self.rec["negative_controls"]
        self.assertEqual(nc["wrong_digest_rejected"], 1)
        self.assertEqual(nc["start_shift_tested"], 8)
        self.assertEqual(nc["start_shift_rejected"], 8)
        self.assertEqual(nc["reloc_shift_tested"], 11)
        self.assertEqual(nc["reloc_shift_rejected"], 11)
        self.assertEqual(nc["bitflip_tested"], 8)
        self.assertEqual(nc["bitflip_rejected"], 8)

    def test_staged_byte_progress_load_coverage_passes(self):
        cov = self.mod.stage_check(ROOT, self.bodies, self.rec_bytes, self.delta)
        l1 = cov["components"]["l1-shared"]
        self.assertGreaterEqual(l1["windows"], 101)
        self.assertGreaterEqual(l1["bytes"], 21634)


if __name__ == "__main__":
    unittest.main()
