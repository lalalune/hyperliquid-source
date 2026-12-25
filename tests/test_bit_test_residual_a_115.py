import importlib.util
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
sys.modules.setdefault("elf_index", types.SimpleNamespace(sections=lambda *a: []))
sys.modules.setdefault("fde_extents", types.SimpleNamespace(eh_frame_records=lambda *a: []))


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def run(mod, raw, regs):
    data = bytes(raw).ljust(16, b"\x90")
    row = mod.decode(lambda va, n: data[va:va + n], 0)
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.cf = machine.zf = machine.sf = machine.of = machine.pf = False
    for index, value in regs.items():
        machine.regs[index] = value
    machine.step(row)
    return row, machine

MODULES = ['re007_oracle_sum_115', 're8_quorum_count115', 'evm_keccak_ripemd_115', 'order_price_shape_115', 'quantities_dispatch115']

class BitTestTests(unittest.TestCase):
    def test_register_forms(self):
        for name in MODULES:
            mod = load(name)
            # 0f a3 c8: bt eax, ecx -- CF from bit, dest unchanged
            row, m = run(mod, [0x0F, 0xA3, 0xC8], {0: 0x4, 1: 2})
            self.assertEqual((row.op, m.regs[0], m.cf), ("bt", 0x4, True), name)
            # 0f b3 c8: btr eax, ecx -- clears the bit
            row, m = run(mod, [0x0F, 0xB3, 0xC8], {0: 0xF, 1: 3})
            self.assertEqual((row.op, m.regs[0], m.cf), ("btr", 0x7, True), name)
            # 0f bb c8: btc eax, ecx -- toggles the bit
            row, m = run(mod, [0x0F, 0xBB, 0xC8], {0: 0x0, 1: 3})
            self.assertEqual((row.op, m.regs[0], m.cf), ("btc", 0x8, False), name)

    def test_immediate_forms(self):
        cases = [
            ([0x0F, 0xBA, 0xE0, 0x03], 0x8, 0x8, True),   # bt eax, 3
            ([0x0F, 0xBA, 0xE8, 0x03], 0x0, 0x8, False),  # bts eax, 3
            ([0x0F, 0xBA, 0xF0, 0x03], 0xF, 0x7, True),   # btr eax, 3
            ([0x0F, 0xBA, 0xF8, 0x03], 0x8, 0x0, True),   # btc eax, 3
        ]
        for name in MODULES:
            mod = load(name)
            for raw, value, expected, cf in cases:
                row, m = run(mod, raw, {0: value})
                self.assertEqual((m.regs[0], m.cf), (expected, cf), (name, raw))

    def test_memory_forms(self):
        # Expected values were measured on an x86-64 CPU. The base is
        # HEAP_BASE + 16; byte -1 is 0x80, bytes 0..8 are 0x02 and zeros.
        minus = (1 << 64) - 1
        cases = [  # code, rcx, CF, changed byte (offset from the base), value
            ("480fa30b", 65, False, None, None),   # bt [rbx], rcx: byte 8
            ("480fa30b", minus, True, None, None),  # byte -1, bit 7
            ("480fab0b", 65, False, 8, 0x02),      # bts
            ("480fb30b", minus, True, -1, 0x00),   # btr
            ("480fbb0b", 65, False, 8, 0x02),      # btc
            ("480fba2341", 0, True, None, None),   # bt [rbx], 65 is masked
            ("480fba2b42", 0, False, 0, 0x06),     # bts [rbx], 66
            ("480fba3341", 0, True, 0, 0x00),      # btr [rbx], 65
            ("480fba3b41", 0, True, 0, 0x00),      # btc [rbx], 65
        ]
        for name in MODULES:
            mod = load(name)
            for code, index, carry, at, value in cases:
                memory = mod.Memory.__new__(mod.Memory)
                memory.image = memory.overlay = None
                memory.stack = bytearray(mod.STACK_SIZE)
                memory.heap = bytearray(mod.HEAP_SIZE)
                memory.stack_base = mod.STACK_TOP - mod.STACK_SIZE
                memory.statics = {}
                memory.fresh = (b"", b"")
                memory.heap[15:17] = b"\x80\x02"
                expected = bytearray(memory.heap)
                if at is not None:
                    expected[16 + at] = value
                machine = mod.Machine.__new__(mod.Machine)
                machine.regs = [0] * 16
                machine.regs[1], machine.regs[3] = index, mod.HEAP_BASE + 16
                machine.cf = machine.zf = machine.sf = machine.of = machine.pf = False
                machine.memory = memory
                data = bytes.fromhex(code).ljust(16, b"\x90")
                machine.step(mod.decode(lambda va, n: data[va:va + n], 0))
                self.assertEqual((machine.cf, memory.heap == expected), (carry, True), (name, code, index))


if __name__ == "__main__":
    unittest.main()
