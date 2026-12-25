"""Regression test for missing sse_arith/fdiv imports in vault_base_conversion115 (#115)."""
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


class TestVaultBaseConversionSseArith(unittest.TestCase):
    def _run_one(self, code, xmm_init):
        spec = importlib.util.spec_from_file_location(
            "vault_base_conversion115", ROOT / "tools" / "vault_base_conversion115.py"
        )
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        m = mod.Machine(None)
        for idx, val in xmm_init.items():
            m.xmm[idx] = val
        padded = code + b"\x90" * 16
        row = mod.decode(lambda va, n: padded[va - 0x1000:va - 0x1000 + n], 0x1000)
        m.step(row)
        return m

    def test_addsd_subsd_mulsd_divsd_execute_and_preserve_upper_64_bits(self):
        upper = 0x1122334455667788 << 64
        # #115 .text encodings: addsd xmm0,xmm1 (f20f58c1), subsd xmm5,xmm2 (f20f5cea),
        # mulsd xmm2,xmm0 (f20f59d0), divsd xmm1,xmm0 (f20f5ec8)
        m = self._run_one(bytes.fromhex("f20f58c1"), {0: upper | _f64_bits(1.5), 1: _f64_bits(2.25)})
        self.assertEqual(m.xmm[0] >> 64, 0x1122334455667788)
        self.assertEqual(_bits_f64(m.xmm[0]), 3.75)

        m = self._run_one(bytes.fromhex("f20f5cea"), {5: upper | _f64_bits(10.0), 2: _f64_bits(3.5)})
        self.assertEqual(m.xmm[5] >> 64, 0x1122334455667788)
        self.assertEqual(_bits_f64(m.xmm[5]), 6.5)

        m = self._run_one(bytes.fromhex("f20f59d0"), {2: upper | _f64_bits(4.0), 0: _f64_bits(-2.5)})
        self.assertEqual(m.xmm[2] >> 64, 0x1122334455667788)
        self.assertEqual(_bits_f64(m.xmm[2]), -10.0)

        m = self._run_one(bytes.fromhex("f20f5ec8"), {1: upper | _f64_bits(9.0), 0: _f64_bits(4.0)})
        self.assertEqual(m.xmm[1] >> 64, 0x1122334455667788)
        self.assertEqual(_bits_f64(m.xmm[1]), 2.25)


if __name__ == "__main__":
    unittest.main()
