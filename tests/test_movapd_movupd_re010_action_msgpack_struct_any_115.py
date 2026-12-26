"""MOVAPD/MOVUPD (66 0f 28/29 and 66 0f 10/11) in the re010_action_msgpack_struct_any_115
interpreter (#115). Its decode() gated the SSE moves on
opsz is None, so every 66h form raised Fault instead of moving
16 bytes (movapd faulting only on an unaligned operand, movupd
tolerating it). Plain MOVAPS/MOVUPS already worked."""
import importlib.util
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
for _name in ("elf_index", "fde_extents"):
    sys.modules.setdefault(_name, types.SimpleNamespace(sections=lambda data: [], eh_frame_records=None, uleb=None))
spec = importlib.util.spec_from_file_location("re010_action_msgpack_struct_any_115", ROOT / "tools" / "re010_action_msgpack_struct_any_115.py")
mod = importlib.util.module_from_spec(spec)
sys.modules["re010_action_msgpack_struct_any_115"] = mod
spec.loader.exec_module(mod)
ENTRY = 0x400000
VAL = bytes(range(16))


class _Image:
    def __init__(self, code):
        self._code = code + bytes(16)
    def read(self, va, n):
        return self._code[va - ENTRY:va - ENTRY + n] if va >= ENTRY else bytes(n)


def run(code, off):
    cls = getattr(mod, "Machine", None) or mod.World
    machine = cls.__new__(cls)
    machine.r = [0] * 16
    machine.r[0] = mod.OUT_BASE + off
    machine.x = [VAL] + [bytes(16)] * 15
    machine.flags = dict(z=1, c=0, s=1, o=0, p=1)
    machine.out = bytearray(range(256))
    machine.des = bytearray(256)
    machine.acc = bytearray(256)
    machine.inp = bytearray(256)
    machine.vis = bytearray(256)
    machine.name = bytearray(256)
    machine.stack = bytearray(256)
    machine.heap = []
    machine.img = _Image(code)
    ins = mod.decode(_Image(code), ENTRY)
    machine.step(ins, ENTRY + ins.size)
    return machine


class MovapdMovupdTest(unittest.TestCase):
    def test_movapd_movupd_load_store(self):
        self.assertEqual(run(b"\x66\x0f\x28\x00", 0).x[0], VAL)
        self.assertEqual(run(b"\x66\x0f\x10\x00", 1).x[0], bytes(range(1, 17)))
        self.assertEqual(bytes(run(b"\x66\x0f\x29\x00", 16).out[16:32]), VAL)
        self.assertEqual(bytes(run(b"\x66\x0f\x11\x00", 1).out[1:17]), VAL)

    def test_movapd_unaligned_faults(self):
        for code in (b"\x66\x0f\x28\x00", b"\x66\x0f\x29\x00"):
            with self.assertRaises(mod.Fault):
                run(code, 1)
            with self.assertRaises(mod.Fault):
                run(code, 8)
        self.assertEqual(run(b"\x0f\x28\x00", 0).x[0], VAL)
        self.assertEqual(run(b"\x0f\x10\x00", 1).x[0], bytes(range(1, 17)))


if __name__ == "__main__":
    unittest.main()
