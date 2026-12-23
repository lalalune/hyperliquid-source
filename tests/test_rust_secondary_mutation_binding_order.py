"""Secondary mutation-binding ordering tests for three Rust harnesses.

Each harness checks its primary mutation bindings occur exactly once,
but three mutants need a second rewrite that was applied as an
unchecked replace inside the mutant loop, after the must-be-new
output directory was created and the o0/o3 profiles had run:

- exchange_freeze_115_rust: '|cadence|' -> '|_cadence|' rename.
  A drifted spelling left 'cadence' unused and the mutant compile
  failed under -D warnings.
- decimal96_rust: 'scale -= 1;' -> saturating rewrite. A drifted
  spelling left the decrement in place; extra occurrences were
  all rewritten, broadening the mutant unchecked.
- gossip_response_record_rust: 'remaining: rest' -> 'remaining'
  inside the invalid-marker slice. A drifted spelling made the
  mutant identical to the original, surfacing only as 'not killed'.

In every case the partial output stranded and retries failed with
'output must be new'. These tests pin that each secondary binding
is counted exactly once before the output directory is created,
and that the rewrite itself replaces a single occurrence. The
harnesses import heavy native-model modules and drive a pinned
rustc, so the ordering is pinned on the source text itself.
"""
import unittest
from pathlib import Path

_TOOLS = Path(__file__).resolve().parents[1] / "tools"

# tool -> (secondary binding, output-mkdir marker, rewrite marker)
_CASES = {
    "exchange_freeze_115_rust": (
        "source.count('|cadence|') == 1",
        "output.mkdir(parents=True)",
        "replace('|cadence|', '|_cadence|', 1)",
    ),
    "decimal96_rust": (
        "text.count('scale -= 1;') == 1",
        "out.mkdir(parents=True)",
        "replace('scale -= 1;', 'scale = scale.saturating_sub(1);', 1)",
    ),
    "gossip_response_record_rust": (
        "invalid.count('remaining: rest')==1",
        "a.output.mkdir(parents=True,exist_ok=False)",
        "replace('remaining: rest','remaining',1)",
    ),
}


class SecondaryMutationBindingOrderTest(unittest.TestCase):
    def test_secondary_binding_checked_before_output_created(self):
        for name, (check, mkdir, rewrite) in _CASES.items():
            with self.subTest(tool=name):
                text = (_TOOLS / (name + ".py")).read_text(encoding="utf8")
                self.assertIn(check, text)
                self.assertIn(rewrite, text)
                self.assertLess(text.index(check), text.index(mkdir))


if __name__ == "__main__":
    unittest.main()
