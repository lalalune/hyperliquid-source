#!/usr/bin/env python3
"""POP r/m (8F /0) in the hash-quorum and hip3-subrecord tools (#115).

Both interpreters decoded POP r64 (58+rd) but refused its r/m sibling
outright ("unsupported opcode 0x8f"): 8F /0 pops into a register or
memory destination, 66h moves a 2-byte slot (REX.W overrides 66h to
8), /1-/7 are #UD, RSP is incremented before the destination address
is formed (so POP [RSP] writes at the post-increment RSP), and flags
are untouched.
"""
import importlib.util
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
for _name in ("elf_index", "fde_extents"):
    sys.modules.setdefault(_name, types.ModuleType(_name))


def load(name):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MODULES = [load("hash_quorum_state_wire_115"),
           load("hip3_subrecord_helpers_115")]
VA = 0x1000
SCRATCH = 0x2000_0000
VALUE = 0x1122334455667788


class FakeImage:
    def __init__(self, code):
        self.code = code
        self.cache = {}
        self.reloc = {}

    def read(self, va, n):
        return (self.code + b"\x90" * 16)[va - VA:va - VA + n]


def run(module, hexbytes, preset=None):
    """Run code ending in RET; stack holds the return sentinel.

    PUSH RAX supplies the popped value, RBX points at SCRATCH.
    """
    machine = module.Machine(FakeImage(bytes.fromhex(hexbytes)), {})
    machine.regs[0] = VALUE
    machine.regs[3] = SCRATCH
    if preset is not None:
        machine.store(SCRATCH, preset, 8)
    machine.zf = machine.cf = True
    machine.run(VA)
    return machine


# mov rax,VALUE is preset instead; code is push rax; <pop form>; ret,
# with stack-balancing padding where a 16-bit pop leaves 6 bytes.
PUSH = "50"
RET = "c3"


class PopRm(unittest.TestCase):
    def test_pop_to_memory_and_register(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                ins = module.decode(FakeImage(bytes.fromhex("8f03")), VA)
                self.assertEqual((ins.op, ins.size, ins.length),
                                 ("pop_rm", 8, 2))
                m = run(module, PUSH + "8f03" + RET, preset=0)
                self.assertEqual(m.load(SCRATCH, 8), VALUE)
                self.assertTrue(m.zf and m.cf)
                # Register form 8F C1 = pop rcx.
                m = run(module, PUSH + "8fc1" + RET)
                self.assertEqual(m.regs[1], VALUE)

    def test_pop16_and_rexw_override(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                # 66 8F 03 pops 2 bytes; add rsp,6 rebalances.
                m = run(module, PUSH + "668f03" + "4883c406" + RET,
                        preset=0xAABBCCDDEEFF0011)
                self.assertEqual(m.load(SCRATCH, 8), 0xAABBCCDDEEFF7788)
                # 66 48 8F 03: REX.W overrides 66h, full 8-byte pop.
                m = run(module, PUSH + "66488f03" + RET, preset=0)
                self.assertEqual(m.load(SCRATCH, 8), VALUE)
                # 66 8F C1 pops 2 bytes into CX, upper bits preserved.
                m = run(module, PUSH + "668fc1" + "4883c406" + RET)
                self.assertEqual(m.regs[1], VALUE & 0xFFFF)

    def test_pop_rsp_destination_and_invalid_forms(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                # POP [RSP]: EA uses post-increment RSP, so the value
                # overwrites the return-sentinel slot and RET then
                # rejects it as an unexpected return address.
                machine = module.Machine(
                    FakeImage(bytes.fromhex(PUSH + "8f0424" + RET)), {})
                machine.regs[0] = VALUE
                with self.assertRaises(module.Reject):
                    machine.run(VA)
                self.assertEqual(
                    machine.load(module.STACK_TOP - 8, 8), VALUE)
                # /1-/7 are #UD; F2/F3-prefixed forms stay refused.
                for hx in ("8f08", "8f38", "f28f03", "f38f03"):
                    with self.assertRaises(module.Reject, msg=hx):
                        module.decode(FakeImage(bytes.fromhex(hx)), VA)


if __name__ == "__main__":
    unittest.main()
