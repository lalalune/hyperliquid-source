"""MOVAPS/MOVAPD (0f 28/29, 66 0f 28/29) and MOVUPD (66 0f 10/11)
in the action_wire_gov_vote_codec_115 interpreter (#115). Its decode() rejected 0f 28/29 and
every 66h form of 0f 10/11, so movaps/movapd/movupd raised Reject
instead of moving 16 bytes (faulting only on an unaligned aligned
form). MOVUPS (0f 10/11) must stay unaligned-tolerant."""
import importlib.util
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
for _name in ("elf_index", "fde_extents"):
    sys.modules.setdefault(_name, types.ModuleType(_name))
spec = importlib.util.spec_from_file_location("action_wire_gov_vote_codec_115", ROOT / "tools" / "action_wire_gov_vote_codec_115.py")
mod = importlib.util.module_from_spec(spec)
sys.modules["action_wire_gov_vote_codec_115"] = mod
spec.loader.exec_module(mod)
ENTRY = 0x400000
VAL = 0x112233445566778899aabbccddeeff00
SCRATCH = 0x10000000


class _Image:
    def __init__(self, code):
        self._code = code + b"\xc3" + bytes(16)
        self.cache = {}
        self.reloc = {}
        self.relative_addends = {}
    def read(self, va, n):
        return self._code[va - ENTRY:va - ENTRY + n]


def run(code, rax):
    machine = mod.Machine(_Image(code), {})
    machine.regs[0] = rax
    machine.xmm[0] = VAL
    for i in range(64):
        machine.mem[SCRATCH + i] = i
    machine.run(ENTRY)
    return machine


class MovapsMovupdTest(unittest.TestCase):
    def test_movaps_movapd_load_store_aligned(self):
        for code in (b"\x0f\x28\x00", b"\x66\x0f\x28\x00"):
            self.assertEqual(run(code, SCRATCH).xmm[0],
                             int.from_bytes(bytes(range(16)), "little"))
        for code in (b"\x0f\x29\x00", b"\x66\x0f\x29\x00"):
            machine = run(code, SCRATCH + 16)
            self.assertEqual(bytes(machine.mem[SCRATCH + 16 + i] for i in range(16)),
                             VAL.to_bytes(16, "little"))

    def test_movaps_movapd_unaligned_fault_movupd_ok(self):
        for code in (b"\x0f\x28\x00", b"\x66\x0f\x28\x00",
                     b"\x0f\x29\x00", b"\x66\x0f\x29\x00"):
            with self.assertRaises(mod.Reject):
                run(code, SCRATCH + 1)
        self.assertEqual(run(b"\x66\x0f\x10\x00", SCRATCH + 1).xmm[0],
                         int.from_bytes(bytes(range(1, 17)), "little"))
        machine = run(b"\x66\x0f\x11\x00", SCRATCH + 1)
        self.assertEqual(bytes(machine.mem[SCRATCH + 1 + i] for i in range(16)),
                         VAL.to_bytes(16, "little"))
        self.assertEqual(run(b"\x0f\x10\x00", SCRATCH + 1).xmm[0],
                         int.from_bytes(bytes(range(1, 17)), "little"))

    def test_rep_repne_prefixed_forms_rejected(self):
        # F2/F3 0F 28/29 are #UD and F2/F3 0F 10/11 are scalar
        # MOVSD/MOVSS, not 16-byte moves: decode must refuse them.
        # The F3 forms hit the global rep guard in decode() (only
        # F3 0F 6F MOVDQU is admitted); F2 is never consumed as a
        # prefix, so it reaches the unknown-opcode Reject.
        for code in (b"\xf3\x0f\x28\x00", b"\xf2\x0f\x29\x00",
                     b"\xf3\x0f\x10\x00", b"\xf2\x0f\x11\x00",
                     b"\xf3\x66\x0f\x28\x00", b"\x66\xf3\x0f\x10\x00"):
            with self.assertRaises(mod.Reject):
                run(code, SCRATCH)


if __name__ == "__main__":
    unittest.main()
