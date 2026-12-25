"""Register-only x86-64 vectors for three silent emulator divergences.

Expected values were produced by single-stepping the same bytes and inputs in
Unicorn; only architecturally defined results are asserted. No captured binary
is read.
"""
import importlib
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

BASE = 0x1000
IMUL_TOOLS = (
    "evm_l1_transfer_json_115", "re11_storage_account_extcodecopy115", "re16_state_materialize115",
    "re21_storage_opcodes_b115", "rmp_newtype_forward_115", "send_to_evm_data_json_115")
MOV16_TOOLS = ("bloom_legacy_probe115", "re21_payer_schedule115", "re21_tx_admission115")
LZCNT_TOOLS = ("bridge_eth_event_wire_115", "risk_position_family115")


class CodeImage:
    """Serves one instruction padded with nops; nothing else is mapped."""

    blob = b""
    relative = {}

    def __init__(self, raw=b""):
        self.raw = raw + b"\x90" * 32

    def code(self, va, size):
        return self.raw[va - BASE:va - BASE + size]


def step_va(name, raw, rax=0, rcx=0, cf=False):
    machine = importlib.import_module(name).Machine(CodeImage(raw))
    machine.regs[0], machine.regs[1], machine.cf = rax, rcx, cf
    return machine, machine.step(BASE)


def step_row(name, raw, rax=0, rcx=0):
    module = importlib.import_module(name)
    row = module.decode(CodeImage(raw).code, BASE)
    machine = module.Machine(CodeImage())
    machine.regs[0], machine.regs[1] = rax, rcx
    machine.step(row)
    return machine


class SilentDivergenceTest(unittest.TestCase):
    def test_imul_immediate_sets_cf_and_of(self):
        """69/6B set CF=OF on signed overflow; CF used to keep its previous value."""
        vectors = (
            (b"\x6b\xc1\xfd", 0x7FFFFFFF, 0x80000003, True),
            (b"\x6b\xc1\xfd", 5, 0xFFFFFFF1, False),
            (b"\x48\x6b\xc1\x03", 1 << 62, 0xC000000000000000, True),
            (b"\x48\x6b\xc1\x03", (1 << 64) - 1, (1 << 64) - 3, False),
            (b"\x69\xc1\x00\x00\x01\x00", 0x8000, 0x80000000, True),
            (b"\x69\xc1\x00\x00\x01\x00", 0x7FFF, 0x7FFF0000, False),
        )
        for name in IMUL_TOOLS:
            for raw, rcx, product, overflow in vectors:
                for stale in (False, True):
                    with self.subTest(tool=name, raw=raw.hex(), rcx=hex(rcx), stale=stale):
                        machine, _ = step_va(name, raw, rcx=rcx, cf=stale)
                        self.assertEqual(machine.regs[0], product)
                        self.assertIs(machine.cf, overflow)
                        self.assertIs(machine.of, overflow)

    def test_mov_r16_imm16_keeps_upper_bits_and_length(self):
        old = 0x1122334455667788
        for name in MOV16_TOOLS:
            for raw, expected in (
                    (b"\x66\xb8\x34\x12", 0x1122334455661234),
                    (b"\xb8\x78\x56\x34\x12", 0x12345678),
                    (b"\x66\x48\xb8" + bytes(range(1, 9)), 0x0807060504030201)):
                with self.subTest(tool=name, raw=raw.hex()):
                    machine, following = step_va(name, raw, rax=old)
                    self.assertEqual(machine.regs[0], expected)
                    self.assertEqual(following, BASE + len(raw))

    def test_f3_0fbd_is_lzcnt_and_plain_0fbd_stays_bsr(self):
        for name in LZCNT_TOOLS:
            for raw, rcx, expected, cf, zf in (
                    (b"\xf3\x48\x0f\xbd\xc1", 0x80, 56, False, False),
                    (b"\xf3\x48\x0f\xbd\xc1", 1 << 63, 0, False, True),
                    (b"\xf3\x48\x0f\xbd\xc1", 0, 64, True, False),
                    (b"\xf3\x0f\xbd\xc1", 1, 31, False, False)):
                with self.subTest(tool=name, raw=raw.hex(), rcx=hex(rcx)):
                    machine = step_row(name, raw, rax=0x55, rcx=rcx)
                    self.assertEqual((machine.regs[0], machine.cf, machine.zf), (expected, cf, zf))
            with self.subTest(tool=name, control="bsr"):
                self.assertEqual(step_row(name, b"\x48\x0f\xbd\xc1", rcx=0x80).regs[0], 7)


if __name__ == "__main__":
    unittest.main()
