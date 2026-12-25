import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import hl_quantities_deploy_dispatch_115 as deploy  # noqa: E402
import hl_quantities_ring_map_115 as ring  # noqa: E402

MODULES = (deploy, ring)


def decode(module, code):
    code = code + b"\x90" * 16
    return module.decode(lambda va, n: code[va - 0x1000:va - 0x1000 + n], 0x1000)


class RetImm16Tests(unittest.TestCase):
    def test_decode_ret_imm16(self):
        # C2 iw is RET imm16 (callee cleans iw argument bytes);
        # both interpreters only decoded plain C3 RET, so C2 hit
        # "undecodable opcode 0xc2".
        for module in MODULES:
            ins = decode(module, b"\xc2\x10\x00")
            self.assertEqual(ins.op, "reti")
            self.assertEqual(ins.size, 3)
            self.assertEqual(ins.target, 0x10)
            # imm16 is unsigned: 0x8000 discards 32768 bytes, not -32768.
            self.assertEqual(decode(module, b"\xc2\x00\x80").target, 0x8000)
            self.assertEqual(decode(module, b"\xc2\x00\x00").target, 0)
            # Plain RET is unchanged.
            plain = decode(module, b"\xc3")
            self.assertEqual((plain.op, plain.size), ("ret", 1))

    def test_execute_ret_imm16_discards_arguments(self):
        for module in MODULES:
            machine = module.Machine(None)
            top = module.STACK_TOP - 0x100
            machine.regs[module.RSP] = top
            machine.memory.write(top, 8, 0x401000)  # return address
            machine.memory.write(top + 8, 8, 0xAAAA)  # pushed argument
            machine.memory.write(top + 16, 8, 0xBBBB)  # pushed argument
            pc = machine.step(decode(module, b"\xc2\x10\x00"))
            self.assertEqual(pc, 0x401000)
            # 8 bytes for the return address + 0x10 discarded arguments.
            self.assertEqual(machine.regs[module.RSP], top + 24)

    def test_execute_ret_imm16_zero_matches_plain_ret(self):
        for module in MODULES:
            machine = module.Machine(None)
            top = module.STACK_TOP - 0x100
            machine.regs[module.RSP] = top
            machine.memory.write(top, 8, 0x402000)
            pc = machine.step(decode(module, b"\xc2\x00\x00"))
            self.assertEqual(pc, 0x402000)
            self.assertEqual(machine.regs[module.RSP], top + 8)


if __name__ == "__main__":
    unittest.main()
