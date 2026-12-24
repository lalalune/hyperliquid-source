"""MIT. RE-007-i3916-perp-user-state-daily-volumes-115: target replay and controls.

Interprets the node #115 writers of field `D` of a `user_to_state` row with
tools/x86_115.py and compares the bytes with the packet's committed vectors
and records. The Rust comparison of the packet is not run here."""
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-007-i3916-perp-user-state-daily-volumes-115"


def load():
    spec = importlib.util.spec_from_file_location("daily_volumes_115", PKT / "verify.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class DailyVolumes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v = load()
        cls.image = cls.v.p.load()
        cls.records = json.loads((PKT / "records.json").read_text())

    def test_functions(self):
        for entry, end in self.v.SPANS.items():
            self.assertEqual(self.image.exact_fde(entry), (entry, end))

    def test_vectors(self):
        lines = self.v.target(self.v.Days(self.image))
        self.assertEqual("".join(line + "\n" for line in lines), (PKT / "vectors.tsv").read_text())
        self.assertEqual(len(lines), self.records["vectors"])

    def test_three_users(self):
        self.assertEqual(self.v.users(self.v.Days(self.image)), self.records["list_sha256"])

    def test_mutations(self):
        got = self.v.controls(self.image)
        self.assertEqual(got, self.records["mutations"])
        self.assertTrue(all(row["outcome"] != "same" for row in got))

    def test_model_is_not_vacuous(self):
        # The same days as a ring and as a tree give other bytes.
        states = {label: state for label, state, _, _ in self.v.states()}
        ring, tree = states["u,D,r ring"], states["u,D,r tree"]
        self.assertEqual(ring[2], tree[2])
        self.assertNotEqual(self.v.value(ring, False), self.v.value(tree, False))


if __name__ == "__main__":
    unittest.main()
