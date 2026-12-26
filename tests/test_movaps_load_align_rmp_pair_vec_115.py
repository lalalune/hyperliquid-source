"""MOVAPS/MOVAPD load alignment fault in the rmp_pair_vec_115 interpreter
(#115). Its step() executed 0f 28 / 66 0f 28 at any address,
silently loading 16 bytes from unaligned memory where the native
instruction faults #GP; the store form already faults. MOVUPS
(0f 10) must stay unaligned-tolerant."""
import importlib.util
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
for _name in ("elf_index", "fde_extents"):
    sys.modules.setdefault(_name, types.SimpleNamespace(sections=lambda data: [], eh_frame_records=None, uleb=None))
spec = importlib.util.spec_from_file_location("rmp_pair_vec_115", ROOT / "tools" / "rmp_pair_vec_115.py")
mod = importlib.util.module_from_spec(spec)
sys.modules["rmp_pair_vec_115"] = mod
spec.loader.exec_module(mod)
ENTRY = 0x400000


class _Image:
    relative = {}
    def __init__(self, code):
        self._code = code
    def code(self, va, size):
        return (self._code + bytes(16))[:size]
    def read(self, va, size):
        return bytes(size)


def machine(code, at):
    m = mod.Machine(_Image(code))
    m.add_region(0x10000, 0x1000, bytes(range(256)) * 4)
    m.regs[0] = at
    return m


class MovapsLoadAlignTest(unittest.TestCase):
    def test_unaligned_movaps_movapd_load_faults(self):
        for code in (bytes([0x0f, 0x28, 0x00]), bytes([0x66, 0x0f, 0x28, 0x00])):
            with self.assertRaises(Exception):
                machine(code, 0x10001).step(ENTRY)

    def test_aligned_movaps_and_unaligned_movups_load(self):
        m = machine(bytes([0x0f, 0x28, 0x00]), 0x10000)
        m.step(ENTRY)
        self.assertEqual(m.xmm[0], int.from_bytes(bytes(range(16)), "little"))
        m = machine(bytes([0x0f, 0x10, 0x00]), 0x10001)
        m.step(ENTRY)
        self.assertEqual(m.xmm[0], int.from_bytes(bytes(range(1, 17)), "little"))


if __name__ == "__main__":
    unittest.main()
