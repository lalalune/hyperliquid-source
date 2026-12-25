"""Multi-byte NOP 0F 1F /0 in two codec interpreters (#115).

Covers the node #115 bodies these tools interpret: the governance
vote/category name codecs (vote serializer 0x3c32d70, category
serializer 0x3c31230, name visitors from 0x23c1690) and the Main/Hip3
per-DEX state codec (serializer 0x2bc2700, exact-name visitor
0x2b94d80), whose bodies are alignment-padded like other node code.
"""
import importlib.util
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
for _name in ("elf_index", "fde_extents"):
    sys.modules.setdefault(_name, types.ModuleType(_name))


def _load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


MODULES = [_load("action_wire_gov_vote_codec_115"),
           _load("dex_kind_state_codec_115")]
BASE = 0x1000


class _Image:
    def __init__(self, code):
        self._code = code + b"\xc3" + bytes(16)
        self.cache = {}

    def read(self, va, n):
        return self._code[va - BASE:va - BASE + n]


def _run(mod, code, regs=None):
    mach = mod.Machine(_Image(code), {})
    for r, v in (regs or {}).items():
        mach.regs[r] = v
    mach.zf = mach.cf = True
    mach.run(BASE)
    return mach


class Nop0f1fTest(unittest.TestCase):
    def test_lengths_and_no_state_change(self):
        for mod in MODULES:
            # 0f 1f 00: nop [rax]; 0f 1f 44 00 00: nop [rax+rax+0];
            # 66 0f 1f 84 00 00 00 00 00: 9-byte nop.  Operand address
            # is never dereferenced (rax points at unset scratch).
            for code in (b"\x0f\x1f\x00", b"\x0f\x1f\x44\x00\x00",
                         b"\x66\x0f\x1f\x84\x00\x00\x00\x00\x00",
                         b"\x0f\x1f\xc0", b"\x48\x0f\x1f\x04\x25\x00\x00\x00\x00"):
                m = _run(mod, code, {0: 0x1000_0000, 3: 0x1122334455667788})
                self.assertEqual(m.regs[0], 0x1000_0000)
                self.assertEqual(m.regs[3], 0x1122334455667788)
                self.assertTrue(m.zf and m.cf)

    def test_nonzero_subcode_refused(self):
        for mod in MODULES:
            with self.assertRaises(mod.Reject):
                _run(mod, b"\x0f\x1f\xc8")  # /1 is not NOP


if __name__ == "__main__":
    unittest.main()
