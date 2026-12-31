import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-i3912-action-wire-len-guards-wave1"


def load_verify():
    spec = importlib.util.spec_from_file_location("i3912_len_guards_w1", PACKET / "verify.py")
    if spec is None or spec.loader is None:
        raise RuntimeError("Failed to load verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class ActionWireLenGuardsWave1Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_verify()
        cls.bodies, cls.rec, cls.delta = cls.mod.build_packet(
            ROOT, double_build=False, run_rust_tests=True
        )
        cls.rec_bytes = (json.dumps(cls.rec, indent=2, sort_keys=True) + "\n").encode("utf-8")

    def test_committed_artifacts_match_fresh_build(self):
        self.assertEqual((PACKET / "bodies.bin").read_bytes(), self.bodies)
        self.assertEqual((PACKET / "records.json").read_bytes(), self.rec_bytes)
        s = self.rec["summary"]
        self.assertEqual(s["fdes_matched"], 28)
        self.assertEqual(s["action_wire_fdes"], 28)
        self.assertEqual(s["total_bytes"], 9384)
        self.assertEqual(s["raw_equal_bytes"], 9206)
        self.assertEqual(s["raw_equal_fdes"], 2)
        self.assertEqual(s["non_reloc_mismatch_bytes"], 0)
        self.assertEqual(s["placed_relocations"], 68)
        self.assertEqual(s["surviving_relocations"], 46)

    def test_negative_controls_all_rejected(self):
        nc = self.rec["negative_controls"]
        self.assertEqual(nc["wrong_digest_rejected"], 1)
        self.assertEqual(nc["start_shift_tested"], 28)
        self.assertEqual(nc["start_shift_rejected"], 28)
        self.assertEqual(nc["reloc_shift_tested"], 68)
        self.assertEqual(nc["reloc_shift_rejected"], 68)
        self.assertEqual(nc["bitflip_tested"], 28)
        self.assertEqual(nc["bitflip_rejected"], 28)

    def test_staged_byte_progress_load_coverage_passes(self):
        cov = self.mod.stage_check(ROOT, self.bodies, self.rec_bytes, self.delta)
        aw = cov["components"]["action-wire"]
        self.assertGreaterEqual(aw["windows"], 28)
        self.assertGreaterEqual(aw["bytes"], 9384)
        self.assertGreaterEqual(aw["raw_equal_bytes"], 9200)
        self.assertGreaterEqual(aw["raw_equal_windows"], 2)


if __name__ == "__main__":
    unittest.main()
