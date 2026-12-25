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


MODULES = ['action_wire_nonce_admission_115', 'action_wire_signing_digest_115', 'node115_consensus_timeout_flow', 're007_oracle_dispatch_115', 'bole_index_writer_115']
# Which register forms each module decodes: bt/bts/btr/btc.
FORMS = {'action_wire_nonce_admission_115': {'bt': 1, 'bts': 1, 'imm': 1}, 'action_wire_signing_digest_115': {'bt': 1, 'bts': 1, 'imm': 1}, 'node115_consensus_timeout_flow': {'bt': 1, 'bts': 1, 'imm': 1}, 're007_oracle_dispatch_115': {'bt': 1, 'bts': 1, 'imm': 1}, 'bole_index_writer_115': {'bt': 1}}
MASK64 = (1 << 64) - 1


class BitTestMemoryOffsetTests(unittest.TestCase):
    def test_register_index_is_signed_bit_offset(self):
        # Base rbx = HEAP_BASE + 16; qword there is 0x02 (bit 1 set),
        # byte at +8 is 0, byte at -1 is 0x80.
        mem = [(15, b"\x80"), (16, b"\x02\x00\x00\x00\x00\x00\x00\x00")]
        for name in MODULES:
            mod = load(name)
            base = mod.HEAP_BASE + 16
            if "bt" in FORMS[name]:
                # 48 0f a3 0b: bt [rbx], rcx with rcx=65 selects byte
                # +8 bit 1 (clear), not bit 65 % 64 of the first qword.
                row, m = run(mod, [0x48, 0x0F, 0xA3, 0x0B],
                             {3: base, 1: 65}, mem)
                self.assertFalse(m.cf, name)
                # rcx=-1 selects byte -1 bit 7 (set).
                row, m = run(mod, [0x48, 0x0F, 0xA3, 0x0B],
                             {3: base, 1: MASK64}, mem)
                self.assertTrue(m.cf, name)
            if "bts" in FORMS[name]:
                # 48 0f ab 0b: bts [rbx], rcx, rcx=65 sets byte +8 bit 1.
                row, m = run(mod, [0x48, 0x0F, 0xAB, 0x0B],
                             {3: base, 1: 65}, mem)
                self.assertFalse(m.cf, name)
                self.assertEqual(m.memory.heap[24], 0x02, name)
                self.assertEqual(m.memory.heap[16], 0x02, name)
            if "btr" in FORMS[name]:
                # 48 0f b3 0b: btr [rbx], rcx, rcx=64 clears byte +8 bit 0.
                row, m = run(mod, [0x48, 0x0F, 0xB3, 0x0B],
                             {3: base, 1: 64}, mem + [(24, b"\xff")])
                self.assertTrue(m.cf, name)
                self.assertEqual(m.memory.heap[24], 0xFE, name)
            if "btc" in FORMS[name]:
                # 48 0f bb 0b: btc [rbx], rcx, rcx=64 toggles byte +8 bit 0.
                row, m = run(mod, [0x48, 0x0F, 0xBB, 0x0B],
                             {3: base, 1: 64}, mem + [(24, b"\x01")])
                self.assertTrue(m.cf, name)
                self.assertEqual(m.memory.heap[24], 0x00, name)

    def test_masked_forms_unchanged(self):
        mem = [(16, b"\x02\x00\x00\x00\x00\x00\x00\x00")]
        for name in MODULES:
            mod = load(name)
            base = mod.HEAP_BASE + 16
            # 48 0f a3 c8: bt rax, rcx -- register destination masks
            # the index to the operand width (65 -> bit 1).
            row, m = run(mod, [0x48, 0x0F, 0xA3, 0xC8], {0: 0x2, 1: 65})
            self.assertTrue(m.cf, name)
            if FORMS[name].get("imm"):
                # 48 0f ba 23 41: bt qword [rbx], 65 -- the immediate
                # form also masks (65 -> bit 1 of the addressed qword).
                row, m = run(mod, [0x48, 0x0F, 0xBA, 0x23, 0x41],
                             {3: base}, mem)
                self.assertTrue(m.cf, name)


if __name__ == "__main__":
    unittest.main()
