import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3914-l1-map-eq-and-cmp-wave2"


def load_verify():
    spec = importlib.util.spec_from_file_location("i3914_l1map_w2", PACKET / "verify.py")
    if spec is None or spec.loader is None:
        raise RuntimeError("Failed to load verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class L1MapEqAndCmpWave2Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_verify()
        cls.bodies, cls.rec, cls.delta = cls.mod.build_packet(
            ROOT, double_build=True, run_rust_tests=True
        )
        cls.rec_bytes = (json.dumps(cls.rec, indent=2) + "\n").encode("utf-8")

    def test_committed_artifacts_match_fresh_double_build(self):
        self.assertEqual((PACKET / "bodies.bin").read_bytes(), self.bodies)
        self.assertEqual((PACKET / "records.json").read_bytes(), self.rec_bytes)
        s = self.rec["summary"]
        self.assertEqual(s["fdes_matched"], 124)
        self.assertEqual(s["l1_shared_fdes"], 15)
        self.assertEqual(s["foundation_fdes"], 109)
        self.assertEqual(s["eq_fdes"], 77)
        self.assertEqual(s["cmp_fdes"], 47)
        self.assertEqual(s["total_bytes"], 51355)
        self.assertEqual(s["raw_equal_bytes"], 50943)
        self.assertEqual(s["non_reloc_mismatch_bytes"], 0)
        self.assertEqual(s["surviving_relocations"], 124)

    def test_negative_controls_all_rejected(self):
        nc = self.rec["negative_controls"]
        self.assertEqual(nc["wrong_digest_rejected"], 1)
        self.assertEqual(nc["start_shift_tested"], 124)
        self.assertEqual(nc["start_shift_rejected"], 124)
        self.assertEqual(nc["bitflip_tested"], 124)
        self.assertEqual(nc["bitflip_rejected"], 124)

    def test_staged_byte_progress_load_coverage_passes(self):
        cov = self.mod.stage_check(ROOT, self.bodies, self.rec_bytes, self.delta)
        l1 = cov["components"]["l1-shared"]
        fn = cov["components"]["foundation"]
        self.assertGreaterEqual(l1["windows"], 110)
        self.assertGreaterEqual(l1["bytes"], 28000)
        self.assertGreaterEqual(fn["windows"], 1200)
        self.assertGreaterEqual(fn["bytes"], 45000)


if __name__ == "__main__":
    unittest.main()
