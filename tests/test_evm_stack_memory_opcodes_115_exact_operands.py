import sys
import types
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

# Stub the evaluator/ELF siblings: only the operand guards and the
# handler/case selection helpers are under test here.
for _name in ("elf_index", "fde_extents"):
    sys.modules.setdefault(_name, types.ModuleType(_name))
_base = types.ModuleType("re11_transient_storage115")
_base.BINARY = Path("hl-node")
_base.SHA256 = "0" * 64
_base.M64 = (1 << 64) - 1
class _ToolError(Exception):
    pass
class _Boundary(Exception):
    pass
_base.ToolError = _ToolError
_base.Boundary = _Boundary
def _fail(msg):
    raise _ToolError(msg)
_base.fail = _fail
_base.decode = lambda code, va: {"op": code[0], "len": 1, "bytes": code[:1]}
class _Machine:
    pass
_base.Machine = _Machine
_base.sweep = lambda image, a, b: []
_base.Image = object
sys.modules["re11_transient_storage115"] = _base

import evm_stack_memory_opcodes_115 as m


class _S(str):
    pass


class ExactOperands(unittest.TestCase):
    def test_malformed_refused(self):
        for code in (bytearray(b"\x90"), [0x90], "x", None, b""):
            with self.assertRaises(ValueError, msg=repr(code)):
                m.decode(code, 0x1000)
        for va in (True, 1.0, "4096", None):
            with self.assertRaises(ValueError, msg=repr(va)):
                m.decode(b"\x90", va)
        rows = [(0x1000, 16, (("B1", 0x60),), [])]
        for op in (True, float(0x60), "96", None):
            with self.assertRaises(ValueError, msg=repr(op)):
                m.handler_of(rows, op, ("B1",))
        with self.assertRaises(ValueError):
            m.handler_of(rows, 0x60, "B1")
        with self.assertRaises(ValueError):
            m.handler_of({0x1000: rows[0]}, 0x60, ("B1",))
        for kwargs in ({"addr": True}, {"op": float(0x60)}, {"table": _S("B1")},
                       {"table": "ZZ"}, {"tag": _S("main")}, {"tag": 1},
                       {"scale": True}, {"scale": "1"}, {"scale": 0},
                       {"scale": -1.0}, {"scale": float("nan")}):
            args = {"addr": 0x1000, "op": 0x60, "table": "B1"}
            args.update(kwargs)
            with self.assertRaises(ValueError, msg=repr(kwargs)):
                m.cases_of(**args)
        with self.assertRaises(ValueError):
            m.gen_cases(None, 0x60, 0x1000, "B1", True)

    def test_well_formed_preserved(self):
        self.assertEqual(m.decode(b"\x90\x90", 0x1000)["op"], 0x90)
        rows = [(0x1000, 16, (("B1", 0x60), ("C", 0x60)), [])]
        self.assertEqual(m.handler_of(rows, 0x60, ("B1", "B2")),
                         (0x1000, 16, "B1"))
        self.assertEqual(m.handler_of(rows, 0x60, ("C",)),
                         (0x1000, 16, "C"))


if __name__ == "__main__":
    unittest.main()
