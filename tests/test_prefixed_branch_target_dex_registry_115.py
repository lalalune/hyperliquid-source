"""Regression: prefixed call/jmp relative targets in dex_registry tools.

The decoders accept 66/2e/f3 prefixes and a REX byte before e8/e9/eb
and count them in the instruction length, and their jcc forms measure
the relative target from the end of the whole instruction
(``va + i + rel``).  The e8/e9 and eb forms instead hardcoded
``va + 5 + rel`` / ``va + 2 + rel``, so a prefixed branch (e.g. the
2e branch-hint prefix the prefix loop explicitly accepts, or a REX
byte) decoded to a target short by the prefix count.  Sibling tools
(ledger_maps_115, ledger_push_115, open_order_threshold_115,
fees_credit_distribution_115) measure from the instruction end.
"""
import importlib.util
import sys
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
# The tools import the shared image readers at module level; stub them
# so the decoder can be exercised without the node image.
sys.modules.setdefault('elf_index', types.SimpleNamespace())
sys.modules.setdefault('fde_extents', types.SimpleNamespace())


def _sx(v, bits):
    v &= (1 << bits) - 1
    return v - (1 << bits) if v >> (bits - 1) else v


sys.modules.setdefault('hip3_subrecord_helpers_115', types.SimpleNamespace(
    TARGET=0, SHA115='', Reject=Exception, Image=object, sx=_sx))

MODULES = ['dex_registry_container_writers_115', 'dex_registry_entry_stages_115']
VA = 0x1000


def load(name):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / 'tools' / (name + '.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class _Img:
    def __init__(self, raw):
        self.raw = raw
        self.cache = {}

    def read(self, va, n):
        return (self.raw + b'\x90' * 16)[:n]


class PrefixedBranchTargetTest(unittest.TestCase):
    def check(self, raw, mn, length, target):
        for name in MODULES:
            with self.subTest(module=name, raw=raw.hex()):
                ins = load(name).decode(_Img(raw), VA)
                self.assertEqual(ins.mn, mn)
                self.assertEqual(ins.length, length)
                self.assertEqual(ins.target, target)

    def test_plain_call_rel32(self):
        self.check(bytes([0xe8, 0x10, 0, 0, 0]), 'call', 5, VA + 5 + 0x10)

    def test_cs_prefix_call_rel32(self):
        # 2e e8 10 00 00 00: target is end-of-instruction + rel32.
        self.check(bytes([0x2e, 0xe8, 0x10, 0, 0, 0]), 'call', 6,
                   VA + 6 + 0x10)

    def test_rex_jmp_rel32_negative(self):
        self.check(bytes([0x48, 0xe9, 0xf0, 0xff, 0xff, 0xff]), 'jmp', 6,
                   VA + 6 - 0x10)

    def test_cs_prefix_jmp_rel8(self):
        self.check(bytes([0x2e, 0xeb, 0x10]), 'jmp', 3, VA + 3 + 0x10)

    def test_plain_jmp_rel8(self):
        self.check(bytes([0xeb, 0xfe]), 'jmp', 2, VA + 2 - 2)

    def test_prefixed_jcc_unchanged(self):
        self.check(bytes([0x2e, 0x74, 0x10]), 'je', 3, VA + 3 + 0x10)


if __name__ == '__main__':
    unittest.main()
