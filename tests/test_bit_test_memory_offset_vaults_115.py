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


MODULES = ['vault_amount_helper115', 'vault_base_conversion115', 'vault_withdraw_gate_115']
FORMS = {'vault_amount_helper115': {'bt': 1, 'btr': 1, 'imm': 1}, 'vault_base_conversion115': {'bt': 1, 'btr': 1, 'imm': 1}, 'vault_withdraw_gate_115': {'bt': 1, 'btr': 1, 'imm': 1}}


class VaultBitTestTests(unittest.TestCase):
    def test_register_index_is_signed_bit_offset(self):
        for name in MODULES:
            mod = load(name)
            base = mod.HEAP_BASE + 16
            if "bt" in FORMS[name]:
                # bt [rbx], rcx: rcx=65 -> byte +8 bit 1 (clear);
                # rcx=-1 -> byte -1 bit 7 (set). Masking to 64 would
                # read bit 1 / bit 63 of the addressed qword instead.
                _, m = run(mod, [0x48, 0x0F, 0xA3, 0x0B], {3: base, 1: 65}, MEM)
                self.assertFalse(m.cf, name)
                _, m = run(mod, [0x48, 0x0F, 0xA3, 0x0B], {3: base, 1: MASK64}, MEM)
                self.assertTrue(m.cf, name)
            if "bts" in FORMS[name]:
                _, m = run(mod, [0x48, 0x0F, 0xAB, 0x0B], {3: base, 1: 65}, MEM)
                self.assertFalse(m.cf, name)
                self.assertEqual(m.memory.heap[24], 0x02, name)
                self.assertEqual(m.memory.heap[16], 0x02, name)
            if "btr" in FORMS[name]:
                _, m = run(mod, [0x48, 0x0F, 0xB3, 0x0B], {3: base, 1: 64},
                           MEM + [(24, b"\xff")])
                self.assertTrue(m.cf, name)
                self.assertEqual(m.memory.heap[24], 0xFE, name)
                self.assertEqual(m.memory.heap[16], 0x02, name)
            if "btc" in FORMS[name]:
                _, m = run(mod, [0x48, 0x0F, 0xBB, 0x0B], {3: base, 1: 64},
                           MEM + [(24, b"\x01")])
                self.assertTrue(m.cf, name)
                self.assertEqual(m.memory.heap[24], 0x00, name)

    def test_masked_forms_unchanged(self):
        for name in MODULES:
            mod = load(name)
            base = mod.HEAP_BASE + 16
            # bt rax, rcx: register destination masks (65 -> bit 1).
            _, m = run(mod, [0x48, 0x0F, 0xA3, 0xC8], {0: 0x2, 1: 65})
            self.assertTrue(m.cf, name)
            if FORMS[name].get("imm"):
                # bt qword [rbx], 65: immediate masks (65 -> bit 1).
                _, m = run(mod, [0x48, 0x0F, 0xBA, 0x23, 0x41], {3: base}, MEM)
                self.assertTrue(m.cf, name)


if __name__ == "__main__":
    unittest.main()
