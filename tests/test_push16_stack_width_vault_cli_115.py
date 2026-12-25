import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import node_runtime_cli_validators_115 as cli  # noqa: E402
import vault_withdraw_gate_115 as vault  # noqa: E402

VA = 0x1000


class StubImage:
    def read(self, addr, count):
        return b"\x90" * count


def vault_step(raw, setup=None):
    m = vault.Machine(None)
    m.regs[vault.RSP] = vault.STACK_TOP - 0x100
    m.regs[vault.RBX] = 0x1122334455667788
    if setup:
        setup(m)
    rsp = m.regs[vault.RSP]
    code = bytes(raw).ljust(16, b"\x90")
    m.step(vault.decode(lambda va, n: code[:n], VA))
    return m, rsp


def cli_step(raw, setup=None):
    e = cli.Emu(StubImage(), patches={VA + i: b for i, b in enumerate(raw)})
    e.regs[3] = 0x1122334455667788
    if setup:
        setup(e)
    rsp = e.regs[4]
    e.ip = VA
    e.step()
    return e, rsp


class Push16Tests(unittest.TestCase):
    def test_vault_push_rm16_uses_two_byte_slot(self):
        m, rsp = vault_step([0x66, 0xFF, 0xF3])  # push bx
        self.assertEqual(m.regs[vault.RSP], rsp - 2)
        self.assertEqual(m.memory.read(m.regs[vault.RSP], 2), 0x7788)

    def test_vault_push_word_at_rsp_reads_before_decrement(self):
        def setup(m):
            m.memory.write(m.regs[vault.RSP], 2, 0xABCD)
        m, rsp = vault_step([0x66, 0xFF, 0x34, 0x24], setup)  # push word [rsp]
        self.assertEqual(m.regs[vault.RSP], rsp - 2)
        self.assertEqual(m.memory.read(m.regs[vault.RSP], 2), 0xABCD)

    def test_vault_push_rm64_controls_unchanged(self):
        for raw in ([0xFF, 0xF3], [0x48, 0xFF, 0xF3], [0x66, 0x48, 0xFF, 0xF3]):
            with self.subTest(raw=bytes(raw).hex()):
                m, rsp = vault_step(raw)  # push rbx (REX.W wins over 66h)
                self.assertEqual(m.regs[vault.RSP], rsp - 8)
                self.assertEqual(m.memory.read(m.regs[vault.RSP], 8), 0x1122334455667788)

    def test_cli_push_pop_r16_use_two_byte_slot(self):
        e, rsp = cli_step([0x66, 0x53])  # push bx
        self.assertEqual(e.regs[4], rsp - 2)
        self.assertEqual(e.rd(e.regs[4], 2), 0x7788)

        def setup(e):
            e.wr(e.regs[4], 2, 0x0099)
        e, rsp = cli_step([0x66, 0x5B], setup)  # pop bx preserves bits 63:16
        self.assertEqual(e.regs[4], rsp + 2)
        self.assertEqual(e.regs[3], 0x1122334455660099)

    def test_cli_push_pop_r64_controls_unchanged(self):
        for raw in ([0x53], [0x48, 0x53], [0x66, 0x48, 0x53]):
            with self.subTest(raw=bytes(raw).hex()):
                e, rsp = cli_step(raw)  # push rbx (REX.W wins over 66h)
                self.assertEqual(e.regs[4], rsp - 8)
                self.assertEqual(e.rd(e.regs[4], 8), 0x1122334455667788)


if __name__ == "__main__":
    unittest.main()
