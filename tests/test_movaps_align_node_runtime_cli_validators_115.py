"""MOVAPS/MOVAPD alignment fault in the node_runtime_cli_validators_115 Emu interpreter
(#115). Its twobyte handler executed 0f 28 / 66 0f 28 (load) and
0f 29 / 66 0f 29 (store) at any address, silently moving 16 bytes
to/from unaligned memory where the native instruction faults #GP.
MOVUPS/MOVUPD (0f 10 / 0f 11) must stay unaligned-tolerant."""
import importlib.util
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
for _name in ("elf_index", "fde_extents"):
    sys.modules.setdefault(_name, types.ModuleType(_name))
spec = importlib.util.spec_from_file_location("node_runtime_cli_validators_115", ROOT / "tools" / "node_runtime_cli_validators_115.py")
mod = importlib.util.module_from_spec(spec)
sys.modules["node_runtime_cli_validators_115"] = mod
spec.loader.exec_module(mod)
ENTRY = 0x400000
VAL = 0x112233445566778899aabbccddeeff00


class _Image:
    def __init__(self, code):
        self._code = code + bytes(16)
    def read(self, va, n):
        return self._code[va - ENTRY:va - ENTRY + n]


def run(code, rax):
    emu = mod.Emu(_Image(code))
    emu.ip = ENTRY
    emu.regs[0] = rax
    emu.xmm[0] = VAL
    emu.wr(0x10000, 32, VAL)
    emu.step()
    return emu


class MovapsAlignTest(unittest.TestCase):
    def test_unaligned_movaps_movapd_fault(self):
        for code in (b"\x0f\x28\x00", b"\x66\x0f\x28\x00",
                     b"\x0f\x29\x00", b"\x66\x0f\x29\x00"):
            with self.assertRaises(mod.Unsupported):
                run(code, 0x10001)
            with self.assertRaises(mod.Unsupported):
                run(code, 0x10008)

    def test_aligned_movaps_and_unaligned_movups_ok(self):
        self.assertEqual(run(b"\x0f\x28\x00", 0x10000).xmm[0], VAL)
        self.assertEqual(run(b"\x66\x0f\x28\x00", 0x10000).xmm[0], VAL)
        emu = run(b"\x0f\x29\x00", 0x10010)
        self.assertEqual(emu.rd(0x10010, 16), VAL)
        self.assertEqual(run(b"\x0f\x10\x00", 0x10001).xmm[0],
                         (VAL >> 8) & ((1 << 128) - 1))
        emu = run(b"\x0f\x11\x00", 0x10001)
        self.assertEqual(emu.rd(0x10001, 16), VAL)


if __name__ == "__main__":
    unittest.main()
