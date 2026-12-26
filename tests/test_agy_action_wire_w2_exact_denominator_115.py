"""Regression: action-wire Wave-2 verifier must pin its 47-window denominator."""
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-agy-action-wire-relocation-fields-w2"
spec = importlib.util.spec_from_file_location("action_wire_w2_verify", PACKET / "verify.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)


def fixture():
    windows = []
    remaining = 13622
    for i in range(47):
        size = remaining if i == 46 else 100
        remaining -= size
        windows.append({"id": f"w{i}", "start": 0x10000 + i * 0x1000, "size": size})
    return {"component": "action-wire", "windows": windows}


class ActionWireExactDenominatorTests(unittest.TestCase):
    def test_exact_fixture_passes(self):
        verify.check_pre_promotion(fixture())

    def test_dropped_duplicated_or_relabelled_rejected(self):
        pre = fixture()
        pre["windows"] = pre["windows"][:-1]
        with self.assertRaises(SystemExit):
            verify.check_pre_promotion(pre)
        pre = fixture()
        pre["windows"][-1] = dict(pre["windows"][0])
        with self.assertRaises(SystemExit):
            verify.check_pre_promotion(pre)
        pre = fixture()
        pre["component"] = "consensus"
        with self.assertRaises(SystemExit):
            verify.check_pre_promotion(pre)


if __name__ == "__main__":
    unittest.main()
