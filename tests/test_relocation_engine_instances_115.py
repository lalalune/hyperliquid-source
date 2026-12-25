"""The relocation engine does not refute a call to another compiled instance of the named generic function."""
import sys
import unittest
from collections import defaultdict
from pathlib import Path
from types import SimpleNamespace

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

    def test_a_core_trait_method_of_a_plain_type_is_named_by_its_path(self):
        mangled = "_ZN68_$LT$node115_action_traits..Action$u20$as$u20$core..clone..Clone$GT$5clone17hee2859991d9fa72eE"
        path = "<node115_action_traits::Action as core::clone::Clone>::clone"
        self.assertEqual(engine.instance_key(mangled), path)
        self.assertEqual(engine.instance_key(path + "::h41d3daccb34256d3"), path)
        for name in ("_ZN42_$LT$$RF$T$u20$as$u20$core..fmt..Debug$GT$3fmt17hd7b28aabe39ab3ccE",  # the type is a parameter
                     "_ZN46_$LT$a..B$u20$as$u20$serde_core..ser..Serialize$GT$9serialize17hd7b28aabe39ab3ccE"):  # the method has one
            self.assertIsNone(engine.source_path(name), name)

    def test_a_hand_named_window_needs_a_text_that_names_the_type(self):
        name = "_ZN68_$LT$vote_clones..action..Template$u20$as$u20$core..clone..Clone$GT$5clone17hc3299ec1a0f27143E"
        mangled = "_RNvXNtCsx_11vote_clones6actionNtB2_%sNtNtCsy_4core5clone5Clone5clone"
        doc = {"records": [{"start": NEW}, {"start": OLD}], "symbols": [mangled % "8Template", mangled % "16TemplateInstance"]}

        def check(row, symbol, text):
            files = SimpleNamespace(json=lambda path: doc)
            hit = {"windows": [], "instances": [[NEW, "f", ["records", row], ["symbols", symbol], text]]}
            engine.check_witnesses(SimpleNamespace(starts={OLD, NEW}), files, {"symbols": {name: hit}}, set())

        check(0, 0, "6actionNtB2_8Template")
        for wrong in ((0, 1, "6actionNtB2_16TemplateInstance"),  # another type
                      (0, 1, "Template"),  # part of another type's name
                      (0, 1, "6actionNtB2_8Template"),  # the text does not hold the quotation any more
                      (1, 0, "6actionNtB2_8Template")):  # the record of another window
            with self.assertRaisesRegex(ValueError, "named instance"):
                check(*wrong)

    def test_a_hand_named_window_does_not_support_another_destination(self):
        hit = {"symbols": {self.name: {"windows": [[OLD]], "instances": [[NEW, "f", [], [], ""]]}}}
        self.assertNotIn(0x3000, engine.instance_windows(hit, [self.name]))
        self.assertEqual(self.predict(hit["symbols"][self.name], [{OLD, NEW}, {0x3000}])[1], {OLD, NEW})


if __name__ == "__main__":
    unittest.main()
