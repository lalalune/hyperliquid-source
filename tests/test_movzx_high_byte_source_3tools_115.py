"""Regression test refusing unprefixed high-byte source registers on movzx (#115)."""
import importlib.util
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(ROOT / "tools"))
for _name, _attrs in (("elf_index", {"sections": lambda blob: []}),
                      ("fde_extents", {"eh_frame_records": lambda blob, sections: (None, [])})):
    if _name not in sys.modules:
        _mod = types.ModuleType(_name)
        for _k, _v in _attrs.items():
            setattr(_mod, _k, _v)
        sys.modules[_name] = _mod

MODULES = ['funding_premium115', 'risk_position_family115', 'risk_position_update115']


def _load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestMovzxHighByteRefusal(unittest.TestCase):
    def test_unprefixed_ah_ch_dh_bh_rejected_while_rex_spl_allowed(self):
        for name in MODULES:
            mod = _load(name)
            with self.subTest(module=name):
                for raw in ("0fb6c4", "0fb6c5", "0fb6c6", "0fb6c7"):  # movzx eax, ah/ch/dh/bh
                    code = bytes.fromhex(raw) + b"\x90" * 8
                    with self.assertRaises(mod.EvidenceError):
                        mod.decode(lambda va, n, c=code: c[va - 0x1000:va - 0x1000 + n], 0x1000)
                # Control: bare REX (0x40) selects SPL/BPL/SIL/DIL and must succeed
                code = bytes.fromhex("400fb6c4") + b"\x90" * 8
                row = mod.decode(lambda va, n, c=code: c[va - 0x1000:va - 0x1000 + n], 0x1000)
                self.assertEqual((row.op, row.b), ("movzx", ("r", 4)))


if __name__ == "__main__":
    unittest.main()
