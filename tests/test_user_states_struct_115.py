"""MIT. RE-007-i3916-user-states-struct-115: target replay and controls.

Interprets the window of the node #115 Clearinghouse writer that writes the
six fields of `user_states` with tools/x86_115.py and compares the bytes with
the packet's committed vectors and records. The Rust comparison of the packet
is not run here."""
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-007-i3916-user-states-struct-115"


def load():
    spec = importlib.util.spec_from_file_location("user_states_struct_115", PKT / "verify.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class UserStatesStruct(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v = load()
        cls.image = cls.v.p.load()
        cls.records = json.loads((PKT / "records.json").read_text())

    def test_functions(self):
        for entry, end in self.v.SPANS.items():
            self.assertEqual(self.image.exact_fde(entry), (entry, end))
        start, end = self.image.exact_fde(self.v.WRITER)
        self.assertTrue(start < self.v.STRUCT[0] < self.v.STRUCT[1] < end)

    def test_vectors(self):
        lines = self.v.target(self.v.UserStates(self.image))
        self.assertEqual("".join(line + "\n" for line in lines), (PKT / "vectors.tsv").read_text())
        self.assertEqual(len(lines), self.records["vectors"])

    def test_mutations(self):
        got = self.v.controls(self.image)
        self.assertEqual(got, self.records["mutations"])
        self.assertTrue(all(row["outcome"] != "same" for row in got))

    def test_model_is_not_vacuous(self):
        # Swapping the two sets, or the form of the open-interest map, gives other bytes.
        states = {label: state for label, state, _, _ in self.v.states()}
        full, tree = states["full"], states["full,tree"]
        tracker = self.v.fp.PLAIN + b"\x90"
        swapped = (full[0], full[5], full[2], full[3], full[4], full[1])
        self.assertNotEqual(self.v.model(full, False, tracker), self.v.model(swapped, False, tracker))
        self.assertNotEqual(self.v.model(full, False, tracker), self.v.model(tree, False, tracker))


if __name__ == "__main__":
    unittest.main()
