import importlib.util
import pathlib
import sys
import unittest

TOOLS = pathlib.Path(__file__).resolve().parents[1] / "tools"
sys.path.insert(0, str(TOOLS))


def load(name):
    spec = importlib.util.spec_from_file_location(name, TOOLS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FakeImage:
    relative = {}

    def __init__(self, code):
        self._code = code

    def code(self, va, n):
        return self._code.ljust(n, b"\x90")[:n]

    def section_of(self, at):
        return (None, None)

    def read(self, at, size):
        raise AssertionError(f"unexpected image read {at:#x}")


class XaddSendVaultMoveTest(unittest.TestCase):
    def check(self, name):
        m = load(name)
        # XADD eax, ecx = 0f c1 c8; XADD [rcx], eax = 0f c1 01; XADD al, cl = 0f c0 c8.
        for hx, op in (("0fc1c8", 0x0FC1), ("0fc101", 0x0FC1), ("0fc0c8", 0x0FC0)):
            f = m.decode(bytes.fromhex(hx) + b"\x90" * 13, 0x1000)
            self.assertEqual((f["op"], f["len"]), (op, 3))
        # Register: dst gets the sum, source gets the old dst, ADD flags set.
        machine = m.Machine(FakeImage(bytes.fromhex("0fc1c8")))
        machine.regs[0], machine.regs[1] = 0xFFFFFFF0, 0x20
        machine.step(0x1000)
        self.assertEqual(machine.regs[0], 0x10)
        self.assertEqual(machine.regs[1], 0xFFFFFFF0)
        self.assertTrue(machine.cf)
        self.assertFalse(machine.zf)
        # Memory: [rcx] gets the sum, eax gets the old memory value.
        machine = m.Machine(FakeImage(bytes.fromhex("0fc101")))
        at = m.STACK_TOP - 0x1000
        machine.store(at, 4, 7)
        machine.regs[1], machine.regs[0] = at, 5
        machine.step(0x1000)
        self.assertEqual(machine.load(at, 4), 12)
        self.assertEqual(machine.regs[0], 7)
        # Byte form preserves the upper bits of both registers.
        machine = m.Machine(FakeImage(bytes.fromhex("0fc0c8")))
        machine.regs[0], machine.regs[1] = 0x1234, 0x5601
        machine.step(0x1000)
        self.assertEqual(machine.regs[0], 0x1235)
        self.assertEqual(machine.regs[1], 0x5634)
        # Aliased XADD eax, eax keeps the sum.
        machine = m.Machine(FakeImage(bytes.fromhex("0fc1c0")))
        machine.regs[0] = 21
        machine.step(0x1000)
        self.assertEqual(machine.regs[0], 42)
        # Neighbour XCHG still decodes.
        f = m.decode(bytes.fromhex("87c8") + b"\x90" * 14, 0x1000)
        self.assertEqual(f["op"], 0x87)

    def test_send_to_evm_data_json(self):
        self.check("send_to_evm_data_json_115")

    def test_vault_move(self):
        self.check("vault_move_115")


if __name__ == "__main__":
    unittest.main()
