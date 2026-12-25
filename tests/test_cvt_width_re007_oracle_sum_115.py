"""Regression test for 32-bit vs 64-bit operand width on cvtsi2sd/cvttsd2si in re007_oracle_sum_115 (#115)."""
import importlib.util
import pathlib
import struct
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


def _f64_bits(val):
    return struct.unpack("<Q", struct.pack("<d", val))[0]


def _bits_f64(bits):
    return struct.unpack("<d", struct.pack("<Q", bits & 0xFFFFFFFFFFFFFFFF))[0]


class TestOracleSumCvtWidth(unittest.TestCase):
    def _load(self):
        spec = importlib.util.spec_from_file_location(
            "re007_oracle_sum_115", ROOT / "tools" / "re007_oracle_sum_115.py"
        )
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    def _run(self, mod, code, regs=None, xmm=None):
        m = mod.Machine(None)
        for k, v in (regs or {}).items():
            m.regs[k] = v
        for k, v in (xmm or {}).items():
            m.xmm[k] = v
        padded = code + b"\x90" * 16
        row = mod.decode(lambda va, n: padded[va - 0x1000:va - 0x1000 + n], 0x1000)
        m.step(row)
        return row, m

    def test_cvtsi2sd_r32_sign_extends_low_32_bits(self):
        mod = self._load()
        # #115 .text encoding: f2 0f 2a c0 = cvtsi2sd xmm0, eax
        upper = 0xCAFEBABE12345678 << 64
        row, m = self._run(mod, bytes.fromhex("f20f2ac0"), regs={0: 0x12345678FFFFFFFE}, xmm={0: upper})
        self.assertEqual(row.width, 4)
        self.assertEqual(m.xmm[0] >> 64, 0xCAFEBABE12345678)
        self.assertEqual(_bits_f64(m.xmm[0]), -2.0)

    def test_cvtsi2sd_r64_uses_full_64_bits(self):
        mod = self._load()
        # f2 48 0f 2a c0 = cvtsi2sd xmm0, rax
        row, m = self._run(mod, bytes.fromhex("f2480f2ac0"), regs={0: 0x00000000FFFFFFFE})
        self.assertEqual(row.width, 8)
        self.assertEqual(_bits_f64(m.xmm[0]), float(0xFFFFFFFE))

    def test_cvttsd2si_r32_width_and_overflow_indefinite(self):
        mod = self._load()
        # f2 0f 2c c0 = cvttsd2si eax, xmm0
        row, m = self._run(mod, bytes.fromhex("f20f2cc0"), regs={0: 0xDEADBEEF11111111}, xmm={0: _f64_bits(-42.9)})
        self.assertEqual(row.width, 4)
        self.assertEqual(m.regs[0], (-42) & 0xFFFFFFFF)
        # Overflow past i32 range produces 0x80000000 zero-extended to 64 bits
        _, m2 = self._run(mod, bytes.fromhex("f20f2cc0"), regs={0: 0xDEADBEEF11111111}, xmm={0: _f64_bits(3e9)})
        self.assertEqual(m2.regs[0], 0x80000000)


if __name__ == "__main__":
    unittest.main()
