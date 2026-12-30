import sys
import types
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

_elf = types.ModuleType("elf_index")
_elf.sections = lambda data: []
_elf.unwind_index = lambda data: None
sys.modules["elf_index"] = _elf
_fde = types.ModuleType("fde_extents")
_fde.eh_frame_records = lambda data, secs: (None, [])
sys.modules["fde_extents"] = _fde

import abci_cancel_state115 as m


class _S(str):
    pass


class _D(dict):
    pass


class ExactOperands(unittest.TestCase):
    def test_malformed_refused(self):
        for header, rows in (("ab", [["x", 1]]), (["a", "b"], {"x": 1}),
                             (["a", "b"], ["xy"]), (["a", "b"], [["x"]]),
                             (["a"], [[None]]), (["a"], [[True]]),
                             (["a"], [[1.5]]), (["a"], [[_S("x")]]),
                             (["a"], [["x\ty"]]), (["a\tb"], [["x"]])):
            with self.assertRaises(ValueError, msg=repr((header, rows))):
                m.tsv(header, rows)
        for value in ({"a": float("nan")}, {"a": float("inf")},
                      _D(a=1), {"a": (1, 2)}, {_S("a"): 1},
                      {"a": _S("x")}, [True, None, object()]):
            with self.assertRaises(ValueError, msg=repr(value)):
                m.json_text(value)

    def test_well_formed_preserved(self):
        self.assertEqual(m.tsv(["a", "b"], [["x", 1], ["y", 2]]),
                         "a\tb\nx\t1\ny\t2\n")
        self.assertEqual(m.tsv(["a"], []), "a\n")
        self.assertEqual(m.json_text({"b": [1, True, None], "a": "x"}),
                         '{\n  "a": "x",\n  "b": [\n    1,\n'
                         '    true,\n    null\n  ]\n}\n')


if __name__ == "__main__":
    unittest.main()
