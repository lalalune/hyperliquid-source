"""Str-subclass field-key guards for the slot-lookup model."""
import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import slot_lookup_append_115 as subject


class SubStr(str):
    pass


class FieldKeyTests(unittest.TestCase):
    def test_subclass_element_key_refused_before_append(self):
        slots = [subject.make_slot()]
        acc = subject.make_accumulator([subject.make_group()])
        element = subject.make_element(key=7, ref=3)
        element[SubStr("key")] = element.pop("key")
        with self.assertRaisesRegex(subject.SlotLookupError, "plain str"):
            subject.slot_lookup(slots, acc, element, 0)
        self.assertEqual(acc["groups"][0]["items"], [])
        self.assertEqual(element["ref"], 3)

    def test_plain_keys_still_append(self):
        slots = [subject.make_slot()]
        acc = subject.make_accumulator([subject.make_group()])
        element = subject.make_element(key=7, ref=3)
        self.assertEqual(
            subject.slot_lookup(slots, acc, element, 0), "append")
        self.assertEqual(acc["groups"][0]["items"], [element])
        self.assertEqual(element["ref"], 4)


if __name__ == "__main__":
    unittest.main()
