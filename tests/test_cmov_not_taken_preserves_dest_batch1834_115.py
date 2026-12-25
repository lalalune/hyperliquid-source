import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import consensus_block_batch_115
import const_name_flow_115
import staking_validator_nested_key115
import transport_registry_map_115

MODULES = (consensus_block_batch_115, const_name_flow_115,
           staking_validator_nested_key115, transport_registry_map_115)
DEST = 0x123456789ABCDEF0
SRC = 0xFEDCBA9876543210


def run(module, code, zf):
    row = module.decode(lambda va, n: code.ljust(n, b"\x90"), 0x1000)
    machine = module.Machine(None)
    machine.regs[module.RAX] = DEST
    machine.regs[module.RBX] = SRC
    machine.zf = zf
    machine.step(row)
    return row, machine.regs[module.RAX]


class CmovNotTakenTests(unittest.TestCase):
    def test_not_taken_cmove32_preserves_full_destination(self):
        # 0f 44 c3 = cmove eax, ebx; with ZF=0 it must not write EAX at
        # all, so RAX bits 63:32 survive (no 32-bit zero-extension).
        for module in MODULES:
            with self.subTest(module=module.__name__):
                row, rax = run(module, b"\x0f\x44\xc3", zf=False)
                self.assertEqual(row.op, "cmov")
                self.assertEqual(rax, DEST)

    def test_taken_cmove32_and_cmovne64_controls(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                _, rax = run(module, b"\x0f\x44\xc3", zf=True)
                self.assertEqual(rax, SRC & 0xFFFFFFFF)
                # 48 0f 45 c3 = cmovne rax, rbx; ZF=1: not taken.
                _, rax = run(module, b"\x48\x0f\x45\xc3", zf=True)
                self.assertEqual(rax, DEST)
                _, rax = run(module, b"\x48\x0f\x45\xc3", zf=False)
                self.assertEqual(rax, SRC)


if __name__ == "__main__":
    unittest.main()
