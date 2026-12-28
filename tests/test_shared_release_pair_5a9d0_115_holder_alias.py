import importlib.util
import pathlib
import unittest


def _load():
    path = (pathlib.Path(__file__).resolve().parents[1] / "tools"
            / "shared_release_pair_5a9d0_115.py")
    spec = importlib.util.spec_from_file_location(
        "shared_release_pair_5a9d0_115", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class SharedReleaseHolderAliasTest(unittest.TestCase):
    def test_same_controls_list_both_phases_refuses(self):
        m = _load()
        # One controls list for the counted array and the
        # vector released every control twice; the count-1
        # control reached the destroy helper twice.
        same = [1, 2]
        with self.assertRaises(ValueError):
            m.release_holder(2, same, same, True)

    def test_distinct_and_single_phase_control(self):
        m = _load()
        # Distinct lists with equal counts release once per
        # phase, in order. The same list with a zero holder
        # count releases through the vector phase only.
        ops, final = m.release_holder(2, [1, 2], [1, 2], True)
        self.assertEqual(final, 0)
        self.assertEqual(
            [op[0] for op in ops],
            ["decrement_plain", "decrement_plain",
             "call_destroy_helper", "decrement_plain",
             "call_destroy_helper", "decrement_plain",
             "reset_end_to_begin"])
        same = [1]
        ops, final = m.release_holder(0, same, same, True)
        self.assertEqual(
            [op[0] for op in ops],
            ["decrement_plain", "call_destroy_helper",
             "reset_end_to_begin"])


if __name__ == "__main__":
    unittest.main()
