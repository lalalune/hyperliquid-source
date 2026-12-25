"""MIT. RE-007-i3916-clearinghouse-elements-115: target replay and controls.

Interprets node #115's MessagePack reader of `Clearinghouse` (0x1beb080) and
the writer 0x4481380 with tools/x86_115.py on inputs with one entry in each
list and map and with the variant `Hip3`, and compares with the packet's
committed vectors and records."""
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-007-i3916-clearinghouse-elements-115"


def load():
    spec = importlib.util.spec_from_file_location("clearinghouse_elements_115", PKT / "verify.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class ClearinghouseElements(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v = load()
        cls.image = cls.v.p.load()
        cls.records = json.loads((PKT / "records.json").read_text())

    def test_functions(self):
        for entry, end in self.v.CALLEES.items():
            self.assertEqual(self.image.exact_fde(entry), (entry, end))
        self.assertEqual(len(self.v.CALLEES), self.records["callees"])

    def test_vectors(self):
        lines, wrong = self.v.target(self.v.Elements(self.image))
        self.assertEqual(wrong, [])
        self.assertEqual("".join(line + "\n" for line in lines), (PKT / "vectors.tsv").read_text())
        self.assertEqual(len(lines), self.records["inputs"])

    def test_controls(self):
        got = self.v.controls(self.image)
        self.assertEqual(got, self.records["mutations"])
        self.assertTrue(all(row["changed"] for row in got))

    def test_model_shape(self):
        v = self.v
        self.assertEqual(len(v.ELEMENTS), 25)
        # Every list and map of the full Clearinghouse of clearinghouse-defaults has an entry here.
        def empty(tree, path=()):
            for name, value in tree:
                if value == []:
                    yield path + (name,)
                elif isinstance(value, tuple):
                    yield from empty(value, path + (name,))
        self.assertEqual(sorted(empty(v.BASE)), sorted(path for path, _ in v.ELEMENTS))
        filled = sum(needed == 0 for _, spec in v.ELEMENTS for _, needed in v.fields(spec))
        self.assertEqual(filled, 10)
        self.assertEqual(sum(needed == 0 for _, needed in v.fields(v.HIP3)), 8)

    def test_counts(self):
        v = self.v
        rows = [case for case in v.cases() if case[0] == "count"]
        self.assertEqual(len(rows), len(v.NAMES))
        self.assertEqual(sum(case[3] is None for case in rows), 3)
        self.assertEqual(sorted(map(len, v.HIDDEN.values())), [1, 1, 2, 2, 3])
        # Each hidden field is in an input of its own.
        labels = " ".join(case[1] for case in v.cases() if case[0] in ("hidden", "price"))
        for name in ("pxdg", " k ", " c ", "ss", "df", "hip3_backstop_liquidator_state", "u given"):
            self.assertIn(name, labels)

    def test_thread_local_sites(self):
        for site, (raw, form, after) in self.v.TLS.items():
            self.assertEqual(self.v.blob(self.image, site, len(raw) // 2).hex(), raw)
            self.assertEqual(after - site, len(raw) // 2)
            self.assertIn(form, (1, 2))

    def test_edits_change_the_input(self):
        seen = {}
        for group, label, raw, want, _ in self.v.cases():
            if group in ("without", "twice"):
                self.assertNotIn(raw, seen.get(group, set()), label)
                seen.setdefault(group, set()).add(raw)
        self.assertEqual(len(seen["without"]), len(seen["twice"]))


if __name__ == "__main__":
    unittest.main()
