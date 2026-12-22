"""Primary mutation-binding ordering tests for two Rust harnesses.

Both harnesses counted each mutation binding exactly once only inside
the mutant loop, after the must-be-new output directory was created
and the o0/o3 (opt0/opt3) profiles had run. A drifted binding in the
crate source therefore stranded a partial output, and every retry
failed ('output must be new' / FileExistsError) even after the source
was fixed. These tests pin that every binding is counted exactly once
before the output directory is created. The harnesses drive a pinned
rustc and native evidence, so ordering is pinned on the source text.
"""
import unittest
from pathlib import Path

_TOOLS = Path(__file__).resolve().parents[1] / "tools"

# tool -> (binding-check marker, output-mkdir marker)
_CASES = {
    "bootstrap_range_115_rust": (
        "need(source.count(before) == 1, 'compiled mutation binding')",
        "output.mkdir(parents=True)",
    ),
    "gossip_rpc_request_rust": (
        "assert raw.count(old)==1",
        "a.output.mkdir(parents=True,exist_ok=False)",
    ),
}


class PrimaryMutationBindingOrderTest(unittest.TestCase):
    def test_binding_checked_before_output_created(self):
        for name, (check, mkdir) in _CASES.items():
            with self.subTest(tool=name):
                text = (_TOOLS / (name + ".py")).read_text(encoding="utf8")
                self.assertIn(check, text)
                self.assertLess(text.index(check), text.index(mkdir))


if __name__ == "__main__":
    unittest.main()
