"""RE-001-node115-instruction-form-census: decode node #115 again and hold the statements of its README."""
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-instruction-form-census"
spec = importlib.util.spec_from_file_location("instruction_form_census", PACKET / "census.py")
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)


class InstructionFormCensus(unittest.TestCase):
    def test_the_census_holds(self):
        saved = json.loads((PACKET / "census.json").read_text())
        self.assertEqual(census.report(census.NODE.read_bytes()), saved)
        self.assertEqual(list(saved["unusual_forms"]), ["repeated prefix"])
        self.assertEqual(saved["longest_instruction"], 15)
        self.assertEqual(saved["extent_bytes"] + saved["gap_padding_bytes"] + saved["gap_code_bytes"] + saved["undecoded_bytes"],
                         saved["executable_bytes"])
        wide = [n for form, n in saved["double_shift_counts"].items() if form[5:].isdigit() and int(form[5:]) >= 32]
        self.assertEqual(sum(wide), 513)

    def test_unusual_forms_are_recognized(self):
        cases = {"f2f30fbdc0": "both f2 and f3", "66eb00": "66 near branch, no rex.w", "6648e900000000": "66 near branch, with rex.w",
                 "66f30fbdc0": "66 with f2 or f3", "678b00": "67", "66669090": None, "66668b00": "repeated prefix"}
        for code, form in cases.items():
            raw = bytes.fromhex(code)
            name, text = ("nop", "") if form is None else ("mov", "eax, dword ptr [rax]")
            self.assertEqual(census.forms(raw, name, text)[1], [form] if form else [], code)
        self.assertEqual(census.forms(bytes.fromhex("f001c8"), "lock add", "eax, ecx")[1], ["lock without a lockable memory destination"])
        self.assertEqual(census.forms(bytes.fromhex("f00108"), "lock add", "dword ptr [rax], ecx")[1], [])


if __name__ == "__main__":
    unittest.main()
