"""The relocation engine does not refute a call to another compiled instance of the named generic function."""
import sys
import unittest
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "research/work-items/RE-001-node115-relocation-engine"))
import engine  # noqa: E402

NAME = "_RINvXs7_NtCs%s_10serde_json2deINtB6_9SeqAccessNtNtB8_4read7StrReadENtNtCsbb4JWg0Ch1E_10serde_core2de9SeqAccess17next_element_seedNtB2X_4UserEB2X_"
OLD, NEW, CALL = 0x1000, 0x2000, {"offset": 1, "kind": 4, "addend": -4}


class Image:
    plt_of, got_of = {}, defaultdict(set)

    def __init__(self, groups):
        self.groups = groups

    def copies(self, va):
        return next(g for g in self.groups if va in g)


class Instances(unittest.TestCase):
    name = engine.symbol_key(NAME % "eoKA1oDG98i")

    def predict(self, hit, groups):
        return engine.predict(Image(groups), 0, [], CALL, (), {self.name}, {}, {"symbols": {self.name: hit}})

    def test_the_crate_hash_does_not_separate_instances_but_the_type_does(self):
        other = engine.symbol_key(NAME % "14QiiMnGqLL")
        self.assertNotEqual(self.name, other)
        self.assertEqual(engine.instance_key(self.name), engine.instance_key(other))
        self.assertNotEqual(engine.instance_key(self.name), engine.instance_key(other.replace("4User", "3Oid")))

    def test_one_window_predicts_its_address(self):
        self.assertEqual(self.predict({"windows": [[OLD]]}, [{OLD}])[1], {OLD})

    def test_instances_with_other_code_predict_nothing(self):
        self.assertIsNone(self.predict({"windows": [[OLD]], "instances": [[NEW]]}, [{OLD}, {NEW}]))

    def test_instances_with_equal_code_predict_the_body(self):
        rule, places, _, single = self.predict({"windows": [[OLD]], "instances": [[NEW]]}, [{OLD, NEW}])
        self.assertEqual((rule, places, single), ("window-symbol", {OLD, NEW}, False))

    def test_only_windows_of_the_named_function_support_a_read_field(self):
        hit = {"symbols": {self.name: {"windows": [[OLD]], "instances": [[NEW]]}, "x": {"windows": [[3]]}}}
        self.assertEqual(engine.instance_windows(hit, [self.name, "x"]), {OLD, NEW})


if __name__ == "__main__":
    unittest.main()
