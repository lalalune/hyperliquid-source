"""Replay of node #115's options-string parser 0x60c1190 against its models."""
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-options-string-parser"
SPEC = importlib.util.spec_from_file_location("options_string_parser_verify_115", PACKET / "verify.py")
packet = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = packet
SPEC.loader.exec_module(packet)


class OptionsStringParser(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = packet.derive()

    def test_record_is_rederived_from_the_target(self):
        self.assertEqual(json.loads((PACKET / "verification.json").read_text()), self.result)

    def test_every_model_agrees_with_the_target(self):
        self.assertEqual(set(self.result["model_disagreements"].values()), {0})
        self.assertEqual(self.result["trim"]["disagreements"], 0)

    def test_whitespace_key_is_stored(self):
        rows = {row["input"]: row for row in self.result["examples"]}
        self.assertEqual(rows["a=1; =2"]["entries"], {"a": "1", " ": "2"})
        self.assertEqual((rows["a=1;=2"]["code"], rows["a=1;=2"]["message"]), (4, "Empty key found"))

    def test_controls_change_the_result(self):
        controls, blank = self.result["controls"], self.result["trim"]["whitespace_only_inputs"]
        self.assertGreater(blank, 0)
        self.assertEqual(controls["patched_0x61d1245_whitespace_only_trimmed_to_empty"], blank)
        self.assertEqual(controls["patched_0x61d1245_other_inputs_changed"], 0)
        self.assertGreater(controls["refuse_whitespace_key_rule_disagreements"], 0)


class OptionsStringShape(unittest.TestCase):
    def test_non_string_surrogate_and_negative_offset_refuse(self):
        sys.path.insert(0, str(ROOT / "tools"))
        import options_string_parser_115 as model

        for bad in (None, b"a=1", ["a=1"], "a=\ud800"):
            with self.assertRaises(ValueError):
                model.parse(bad)
        for bad_start in (-1, True, 1.0):
            with self.assertRaises(ValueError):
                model.next_token("a;b", bad_start)
        self.assertEqual(model.parse("a=1"), (0, "", {"a": "1"}))
        self.assertEqual(model.next_token("a;b", 0), (None, "a", 1))


if __name__ == "__main__":
    unittest.main()
