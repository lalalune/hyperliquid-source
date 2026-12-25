import importlib.util
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
sys.modules.setdefault("elf_index", types.SimpleNamespace(sections=lambda *a: []))
sys.modules.setdefault("fde_extents", types.SimpleNamespace(eh_frame_records=lambda *a: []))
sys.modules.setdefault("x86_115", types.SimpleNamespace(fdiv=lambda *a: 0, sse_arith=lambda *a: 0))
sys.modules.setdefault("token_decimal_scaling_115", types.SimpleNamespace(TOKEN_STRIDE=0x50))
sys.modules.setdefault("decimal_from_f64_115", types.SimpleNamespace(spec_kernel=None))


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def run(mod, raw, regs, mem=()):
    data = bytes(raw).ljust(16, b"\x90")
    row = mod.decode(lambda va, n: data[va:va + n], 0)
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.cf = machine.zf = machine.sf = machine.of = machine.pf = False
    machine.af = False
    machine.intercepts = {}
    machine.calls = {}
    machine.slots = {}
    machine.cache = {}
    machine.seen = set()
    machine.steps = 0
    machine.xmm = [0] * 16
    memory = mod.Memory.__new__(mod.Memory)
    memory.image = None
    memory.stack = bytearray(mod.STACK_SIZE)
    memory.heap = bytearray(mod.HEAP_SIZE)
    memory.stack_base = mod.STACK_TOP - mod.STACK_SIZE
    memory.statics = {}
    memory.fresh = (bytes(mod.STACK_SIZE), bytes(mod.HEAP_SIZE))
    memory.overlay = None
    machine.memory = memory
    for offset, blob in mem:
        memory.heap[offset:offset + len(blob)] = blob
    for index, value in regs.items():
        machine.regs[index] = value
    machine.step(row)
    return row, machine


MASK64 = (1 << 64) - 1
MEM = [(15, b"\x80"), (16, b"\x02\x00\x00\x00\x00\x00\x00\x00")]


class QuantitiesBtDecodeTests(unittest.TestCase):
    """0F A3 is BT (destination unchanged); BTR is 0F B3."""

    def test_bt_register_destination_unchanged(self):
        mod = load("quantities_price_map_115")
        # bt rax, rcx with rcx=65: CF = bit 1, rax unchanged.
        row, m = run(mod, [0x48, 0x0F, 0xA3, 0xC8], {0: 0x2, 1: 65})
        self.assertEqual(row.op, "bt")
        self.assertTrue(m.cf)
        self.assertEqual(m.regs[0], 0x2)

    def test_bt_memory_signed_offset_unchanged(self):
        mod = load("quantities_price_map_115")
        base = mod.HEAP_BASE + 16
        # bt [rbx], rcx, rcx=65: byte +8 bit 1 (clear); memory intact.
        _, m = run(mod, [0x48, 0x0F, 0xA3, 0x0B], {3: base, 1: 65}, MEM)
        self.assertFalse(m.cf)
        self.assertEqual(m.memory.heap[16], 0x02)
        # rcx=-1: byte -1 bit 7 (set).
        _, m = run(mod, [0x48, 0x0F, 0xA3, 0x0B], {3: base, 1: MASK64}, MEM)
        self.assertTrue(m.cf)
        self.assertEqual(m.memory.heap[15], 0x80)

    def test_bt_immediate_still_masked(self):
        mod = load("quantities_price_map_115")
        base = mod.HEAP_BASE + 16
        _, m = run(mod, [0x48, 0x0F, 0xBA, 0x23, 0x41], {3: base}, MEM)
        self.assertTrue(m.cf)


if __name__ == "__main__":
    unittest.main()
