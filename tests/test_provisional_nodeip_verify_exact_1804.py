"""Regression: duplicate provisional/source rows, self-donors and degenerate tables must be refused."""
import csv
import importlib.util
import json
from pathlib import Path
import struct
import sys
import tempfile
import types
import unittest

sys.modules.setdefault("unwind_compare_115", types.SimpleNamespace(SHA256="0" * 64))
TARGET = (Path(__file__).resolve().parents[1]
          / "research/work-items/RE-006-i3911-provisional-nodeip-placement/verify.py")
spec = importlib.util.spec_from_file_location("provisional_verify", TARGET)
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


class Exact(unittest.TestCase):
    def test_table_and_read_exact(self):
        with self.assertRaisesRegex(ValueError, "table inputs"):
            v.table(struct.pack("<ii", 100, 100), 0, 100, [0, 0])

        class Image:
            data = b"abcd"

            def _offset(self, section, addr):
                return 0

        with self.assertRaisesRegex(ValueError, "read length"):
            v.read_data(Image(), ".rodata", 0x1000, 0)
        with self.assertRaisesRegex(ValueError, "nearest candidates"):
            v.nearest([], 100)

    def test_donor_is_not_self(self):
        fields = [(4, 4, -4, '["symbol", "test"]')]
        meta = {a: ("f", fields) for a in (100, 110)}
        self.assertEqual(v.select(meta, set())(100, 0), (110, 4))

    def test_scope_and_sources_exact(self):
        with tempfile.TemporaryDirectory() as d:
            items = Path(d)
            v.ITEMS = items
            scope = items / "RE-001-node115-identity-gate-scopes"
            scope.mkdir(parents=True)
            rows = [["transport", "none", "0x1000", "236", "700"]]
            rows += [["transport", "none", hex(0x2000 + 0x100 * i), "236", "5"]
                     for i in range(11)]
            rows.append(["transport", "none", "0x1000", "236", "14"])
            rows += [["transport", "yes", hex(0x9000 + i), "236", "0"] for i in range(2)]
            rows += [["transport", "yes", hex(0xa000 + i), "262", "0"] for i in range(3)]
            with (scope / "missing.tsv").open("w", newline="") as f:
                w = csv.writer(f, delimiter="\t")
                w.writerow(["component", "published", "address", "bytes", "differing"])
                w.writerows(rows)
            with self.assertRaisesRegex(ValueError, "duplicate provisional row"):
                v.scope()

            for kind, doc in (
                ("serializers", {"records": [{
                    "start": 100, "symbol": "a",
                    "relocations": [{"offset": 0, "kind": 4, "addend": -4}],
                    "refers": [["symbol", "x"]]}]}),
                ("deserializers", {"records": [{"start": 100, "source": "s"}],
                                   "sources": {"s": {
                                       "symbol": "b",
                                       "relocations": [{"offset": 0, "kind": 4, "addend": -4}],
                                       "refers": [["symbol", "x"]]}}}),
            ):
                packet = items / f"RE-010-alt-action-{kind}"
                packet.mkdir(parents=True)
                (packet / "comparison.json").write_text(json.dumps(doc))
            with self.assertRaisesRegex(ValueError, "duplicate source start"):
                v.sources()


if __name__ == "__main__":
    unittest.main()
