"""MIT. RE-007-i3916-user-row-field-forms-115: target replay and controls.

Interprets node #115's MessagePack reader of `UserStates` (0x1929ae0) with
tools/x86_115.py on one user row in which one number at a time is given in
45 forms, and compares with the packet's committed vectors and records."""
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-007-i3916-user-row-field-forms-115"


def load():
    spec = importlib.util.spec_from_file_location("user_row_field_forms_115", PKT / "verify.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class UserRowFieldForms(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v = load()
        cls.image = cls.v.p.load()
        cls.records = json.loads((PKT / "records.json").read_text(encoding='utf-8'))

    def test_functions(self):
        for entry, end in self.v.CALLEES.items():
            self.assertEqual(self.image.exact_fde(entry), (entry, end))
        self.assertEqual(len(self.v.CALLEES), self.records["callees"])

    def test_vectors(self):
        # target() raises when the reader and the model differ on any input.
        lines, wrong = self.v.target(self.v.Forms(self.image))
        self.assertEqual(wrong, [])
        self.assertEqual("".join(line + "\n" for line in lines), (PKT / "vectors.tsv").read_text(encoding='utf-8'))
        self.assertEqual(len(lines), self.records["inputs"])

    def test_controls(self):
        got = self.v.controls(self.image)
        self.assertEqual(got, self.records["mutations"])
        self.assertTrue(all(row["changed"] for row in got))

    def test_model_tells_the_kinds_apart(self):
        e = self.v.expect
        self.assertEqual(e("NtliPriv", [5, 6]), ("ok", 5))
        self.assertTrue(e("u64", [5, 6]).startswith("marker"))
        self.assertEqual(e("NtlPriv", 1 << 63), ("ok", 1 << 63))
        self.assertIn("when visiting u64", e("SziPriv", 1 << 63))
        self.assertIn("when visiting i64", e("NtlPriv", -1))
        self.assertIn("nonzero", e("nonzero", 0))
        self.assertEqual(e("usize", 0), ("ok", 0))
        # A model that accepted everything, or refused everything, would not pass.
        outcomes = [isinstance(want, str) for _, _, _, want in self.v.cases()]
        self.assertTrue(any(outcomes) and not all(outcomes))

    def test_inputs_differ(self):
        rows = [self.v.pack(row) for group, _, row, _ in self.v.cases() if group != "names"]
        self.assertEqual(len(rows), len(self.v.FIELDS) * len(self.v.FORMS))
        for name, row, path, _ in self.v.FIELDS:
            self.assertEqual(len({self.v.pack(self.v.sub(row, path, form)) for _, form in self.v.FORMS}), len(self.v.FORMS), name)


if __name__ == "__main__":
    unittest.main()
