#!/usr/bin/env python3
"""Regression tests for split/transition fact native widths."""
import importlib.util, os, sys, types, unittest
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _name, _attrs in {
        "elf_index": {"sections": lambda d: [], "unwind_index": lambda d: ([], [])},
        "fde_extents": {"eh_frame_records": lambda d, s: (None, []),
                        "uleb": lambda d, p, l: (0, p)}}.items():
    _m = types.ModuleType(_name)
    for _k, _v in _attrs.items():
        setattr(_m, _k, _v)
    sys.modules.setdefault(_name, _m)
_spec = importlib.util.spec_from_file_location(
    "abci_result_bridge115", os.path.join(ROOT, "tools", "abci_result_bridge115.py"))
mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mod)

FACTS = dict(leaf_entry_limit=11, split_lower_cut=5, split_upper_cut=6,
             split_left_pivot=4, split_mid_pivot=5, split_right_pivot=6,
             split_right_adjust=-7)


class FactWidthTest(unittest.TestCase):
    def test_wide_pivot_rejected(self):
        # Pivots are imm32 (mov r15d): 2**32+4 is not a pivot fact.
        with self.assertRaises(ValueError):
            mod.split_pivot(0, dict(FACTS, split_left_pivot=(1 << 32) + 4))

    def test_wide_limit_and_threshold_rejected(self):
        # Limit/cuts and both thresholds are imm8 operands.
        with self.assertRaises(ValueError):
            mod.split_pivot(12, dict(FACTS, leaf_entry_limit=256 + 11))
        with self.assertRaises(ValueError):
            mod.transition(True, 100, False,
                           dict(tree_to_ring_threshold=256 + 32,
                                ring_to_tree_threshold=64))

    def test_exact_facts_unchanged(self):
        self.assertEqual(mod.split_pivot(0, FACTS), (4, 0, 0))
        self.assertEqual(mod.split_pivot(11, FACTS), (6, 1, 4))
        self.assertEqual(mod.transition(True, 31, False,
                                        dict(tree_to_ring_threshold=32,
                                             ring_to_tree_threshold=64)),
                         "tree_to_ring")
        self.assertEqual(mod.transition(True, 32, False,
                                        dict(tree_to_ring_threshold=32,
                                             ring_to_tree_threshold=64)),
                         "keep")


if __name__ == "__main__":
    unittest.main()
