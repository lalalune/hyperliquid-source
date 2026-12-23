"""Mutation-binding ordering tests for two Rust harnesses.

Both harnesses counted each mutation binding exactly once only inside
the mutant loop, after the must-be-new output directory was created
(exist_ok=False) and the first builds and fixture sweeps had run. A
drifted binding in the crate source therefore stranded a partial
output, and every retry failed with FileExistsError even after the
source was fixed. These tests pin that every binding is counted
exactly once before the output directory is created. The harnesses
drive a pinned rustc and native evidence, so ordering is pinned on
the source text.
"""
import unittest
from pathlib import Path

_TOOLS = Path(__file__).resolve().parents[1] / "tools"


class RemainingMutationBindingOrderTest(unittest.TestCase):
    def test_binding_checked_before_output_created(self):
        for name in ("checksum_selector2_rust", "daycount115_rust"):
            with self.subTest(tool=name):
                text = (_TOOLS / (name + ".py")).read_text(encoding="utf8")
                check = "if source.count(old)!=1"
                mkdir = "output.mkdir(parents=True,exist_ok=False)"
                self.assertIn(check, text)
                self.assertLess(text.index(check), text.index(mkdir))


if __name__ == "__main__":
    unittest.main()
