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


DST = 0x0F0F0F0F0F0F0F0FF0F0F0F0F0F0F0F0
SRC = 0xFF00FF00FF00FF0000FF00FF00FF00FF
WANT = (~DST & ((1 << 128) - 1)) & SRC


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


class AndnpsSendVaultMoveTest(unittest.TestCase):
    def check(self, name):
        m = load(name)
        # ANDNPS xmm0, xmm1 = 0f 55 c1; ANDNPS xmm0, [rcx] = 0f 55 01.
        f = m.decode(bytes.fromhex("0f55c1") + b"\x90" * 13, 0x1000)
        self.assertEqual((f["op"], f["len"], f["reg"]), (0x0F55, 3, 0))
        f = m.decode(bytes.fromhex("0f5501") + b"\x90" * 13, 0x1000)
        self.assertEqual((f["op"], f["len"]), (0x0F55, 3))
        # Register execution: dst = ~dst & src over all 128 bits.
        machine = m.Machine(FakeImage(bytes.fromhex("0f55c1")))
        machine.xmm[0] = DST
        machine.xmm[1] = SRC
        machine.step(0x1000)
        self.assertEqual(machine.xmm[0], WANT)
        # Memory execution from an aligned 16-byte operand.
        machine = m.Machine(FakeImage(bytes.fromhex("0f5501")))
        at = m.STACK_TOP - 0x1000
        machine.store(at, 16, SRC)
        machine.regs[1] = at
        machine.xmm[0] = DST
        machine.step(0x1000)
        self.assertEqual(machine.xmm[0], WANT)
        # 66 0f 55 (ANDNPD) stays rejected, like 66 forms of ANDPS/ORPS here.
        machine = m.Machine(FakeImage(bytes.fromhex("660f55c1")))
        machine.xmm[0] = DST
        machine.xmm[1] = SRC
        with self.assertRaises(Exception):
            machine.step(0x1000)
        # Neighbours ANDPS/ORPS still decode.
        for hx, op in (("0f54c1", 0x0F54), ("0f56c1", 0x0F56)):
            f = m.decode(bytes.fromhex(hx) + b"\x90" * 13, 0x1000)
            self.assertEqual(f["op"], op)

    def test_send_to_evm_data_json(self):
        self.check("send_to_evm_data_json_115")

    def test_vault_move(self):
        self.check("vault_move_115")


if __name__ == "__main__":
    unittest.main()
