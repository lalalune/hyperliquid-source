"""compare.py stored() must hold exactly the two readers and account for every stored byte."""
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-action-wire-open-readers"
sys.path.insert(0, str(ROOT / "tools"))
spec = importlib.util.spec_from_file_location("action_wire_open_readers_compare", PACKET / "compare.py")
compare = importlib.util.module_from_spec(spec)
spec.loader.exec_module(compare)


def cases():
    return [dict(key=k, start=s, end=e) for k, (s, e, _) in compare.FUNCTIONS.items()]


class StoredCases(unittest.TestCase):
    def stored(self, cs, extra=b""):
        with tempfile.TemporaryDirectory() as td:
            here = Path(td)
            (here / "cases.json").write_text(json.dumps(cs))
            (here / "bodies.bin").write_bytes(b"\x90" * sum(c["end"] - c["start"] for c in cs) + extra)
            with mock.patch.object(compare, "HERE", here):
                return list(compare.stored())

    def test_both_readers_exact(self):
        self.assertEqual(len(self.stored(cases())), 2)

    def test_a_dropped_reader_is_refused(self):
        with self.assertRaises(Exception):
            self.stored(cases()[:1])

    def test_trailing_bytes_are_refused(self):
        with self.assertRaises(Exception):
            self.stored(cases(), extra=b"\x90")


if __name__ == "__main__":
    unittest.main()
