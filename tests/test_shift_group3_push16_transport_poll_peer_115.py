"""Group-2/group-3, push/pop-r16, push-imm, xchg, cbw/cwd, ret-imm16
forms for the transport poll-shell and peer-count evaluators (#115).

Both tools decoded only a slice of these encodings: 66 50 pushed an
8-byte slot, rotates/SAL/SAR and byte/CL shifts were refused (peer
count had only C1 shl/shr and a masked count of 0 still wrote the
width-truncated result back), group-3 mul/imul/div/idiv/not and the
F6 test form were missing, and 68/6a/86/87/90-97/98/99/c2/ff-/6/8f
had no decode at all.  The same byte sequences run on both machines.
"""
import importlib.util
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
ENTRY = 0x1000


def load(name):
    for stub in ("elf_index", "fde_extents"):
        mod = types.ModuleType(stub)
        mod.sections = lambda data: []
        mod.fde_extents = lambda data: []
        sys.modules.setdefault(stub, mod)
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


poll = load("transport_poll_shells_115")
peer = load("transport_peer_count_115")


class FakeImage:
    def __init__(self, code):
        self.code = code

    def read(self, va, size):
        chunk = self.code[va - ENTRY:va - ENTRY + size]
        return chunk + bytes(size - len(chunk))


def run_poll(code, regs=None):
    mem = {}
    machine = poll.Machine(FakeImage(code), {}, mem)
    rsp = poll.STACK_TOP - 8
    for i in range(8):
        mem[rsp + i] = (poll.SENTINEL >> (8 * i)) & 0xFF
    machine.reg[4] = rsp
    for idx, value in (regs or {}).items():
        machine.reg[idx] = value
    assert machine.run(ENTRY) == "ret"
    return machine


def run_peer(code, regs=None):
    machine = peer.Machine(None, None)
    machine.fresh()
    table, va = {}, ENTRY
    while va < ENTRY + len(code):
        insn = peer.decode(code, ENTRY, va)
        table[va] = insn
        va = insn.next
    for idx, value in (regs or {}).items():
        machine.regs[idx] = value
    outcome = machine.run(ENTRY, (), [table])
    assert outcome.kind == "return", outcome
    return machine


def both(code, regs=None):
    """Run one sequence on both; return (poll_regs, peer_regs)."""
    return run_poll(code, regs).reg, run_peer(code, regs).regs


class Forms(unittest.TestCase):
    def test_push_pop_r16_and_push_imm(self):
        # push ax / pop cx keeps the upper half of RCX.
        code = bytes.fromhex("66506659c3")
        regs = {0: 0x11223344, 1: 0xAABBCCDD}
        for out in both(code, regs):
            self.assertEqual(out[1], 0xAABB3344)
        # push imm16 / pop ax; push imm32 sign-extended; push imm8.
        for out in both(bytes.fromhex("666834126658c3"), {0: 0x1122334455667788}):
            self.assertEqual(out[0], 0x1122334455661234)
        for out in both(bytes.fromhex("68ffffffff58c3")):
            self.assertEqual(out[0], 0xFFFFFFFFFFFFFFFF)
        for out in both(bytes.fromhex("6a8058c3")):
            self.assertEqual(out[0], 0xFFFFFFFFFFFFFF80)

    def test_ret_imm16(self):
        poll_m = run_poll(bytes.fromhex("c20800"))
        self.assertEqual(poll_m.reg[4], poll.STACK_TOP + 8)
        peer_m = run_peer(bytes.fromhex("c20800"))
        self.assertEqual(peer_m.regs[4], peer.STACK_TOP - 64 + 8)

    def test_xchg_cbw_cwd(self):
        # xchg eax, ecx zero-extends both; xchg al, bl; xchg rax, r8.
        for out in both(bytes.fromhex("91c3"), {0: 0x1122334455667788, 1: 0x99AABBCCDDEEFF00}):
            self.assertEqual((out[0], out[1]), (0xDDEEFF00, 0x55667788))
        for out in both(bytes.fromhex("86d8c3"), {0: 0x11, 3: 0x22}):
            self.assertEqual((out[0] & 0xFF, out[3] & 0xFF), (0x22, 0x11))
        for out in both(bytes.fromhex("4990c3"), {0: 1, 8: 2}):
            self.assertEqual((out[0], out[8]), (2, 1))
        # cbw / cwde / cdq / cqo.
        for out in both(bytes.fromhex("b0806698c3"), {0: 0x1122334455667788}):
            self.assertEqual(out[0], 0x112233445566FF80)
        for out in both(bytes.fromhex("98c3"), {0: 0x1122334480001234}):
            self.assertEqual(out[0], 0xFFFF1234)
        for out in both(bytes.fromhex("99c3"), {0: 0x80000000, 2: 0x1122334455667788}):
            self.assertEqual(out[2], 0xFFFFFFFF)
        for out in both(bytes.fromhex("4899c3"), {0: 0x8000000000000000}):
            self.assertEqual(out[2], 0xFFFFFFFFFFFFFFFF)

    def test_shifts_rotates(self):
        # Masked count 0 writes nothing (upper half survives).
        for out in both(bytes.fromhex("c1e000c3"), {0: 0x1122334455667788}):
            self.assertEqual(out[0], 0x1122334455667788)
        # sar / sal / rol / ror by 1 and by imm8, byte by CL.
        for out in both(bytes.fromhex("d1f8c3"), {0: 0x80000000}):
            self.assertEqual(out[0], 0xC0000000)
        for out in both(bytes.fromhex("d1f0c3"), {0: 0x40000001}):
            self.assertEqual(out[0], 0x80000002)
        for out in both(bytes.fromhex("d1c0c3"), {0: 0x80000001}):
            self.assertEqual(out[0], 0x00000003)
        for out in both(bytes.fromhex("c1c802c3"), {0: 0x00000003}):
            self.assertEqual(out[0], 0xC0000000)
        for out in both(bytes.fromhex("d2e0c3"), {0: 0x41, 1: 2}):
            self.assertEqual(out[0] & 0xFF, 0x04)
        for out in both(bytes.fromhex("c0e001c3"), {0: 0x1122334455667781}):
            self.assertEqual(out[0], 0x1122334455667702)
        # rcl/rcr through a CF set by cmp eax, 1 with eax = 0.
        for out in both(bytes.fromhex("83f801d1d3c3"), {0: 0, 3: 0x80000000}):
            self.assertEqual(out[3], 0x00000001)
        for out in both(bytes.fromhex("83f801d1dbc3"), {0: 0, 3: 0x00000001}):
            self.assertEqual(out[3], 0x80000000)

    def test_group3(self):
        # mul / imul / div / idiv, wider and byte forms; not / neg.
        for out in both(bytes.fromhex("f7e3c3"), {0: 0x10000, 3: 0x10000}):
            self.assertEqual((out[0], out[2]), (0, 1))
        for out in both(bytes.fromhex("f7ebc3"), {0: 0xFFFFFFFD, 3: 4}):
            self.assertEqual((out[0], out[2]), (0xFFFFFFF4, 0xFFFFFFFF))
        for out in both(bytes.fromhex("f7f3c3"), {0: 100, 2: 0, 3: 7}):
            self.assertEqual((out[0], out[2]), (14, 2))
        for out in both(bytes.fromhex("99f7fbc3"), {0: 0xFFFFFFF9, 3: 2}):
            self.assertEqual((out[0], out[2]), (0xFFFFFFFD, 0xFFFFFFFF))
        for out in both(bytes.fromhex("f6f3c3"), {0: 100, 3: 7}):
            self.assertEqual(out[0] & 0xFFFF, 0x020E)
        for out in both(bytes.fromhex("f6fbc3"), {0: 0xFFF9, 3: 2}):
            self.assertEqual(out[0] & 0xFFFF, 0xFFFD)
        for out in both(bytes.fromhex("f7d3c3"), {3: 0x0F0F0F0F}):
            self.assertEqual(out[3], 0xF0F0F0F0)
        for out in both(bytes.fromhex("f7dbc3"), {3: 5}):
            self.assertEqual(out[3], 0xFFFFFFFB)
        # F6 /0 test bl, 0x0f then setne al (0f 95 c0).
        for out in both(bytes.fromhex("f6c30f0f95c0c3"), {0: 0xFF, 3: 0xF0}):
            self.assertEqual(out[0] & 0xFF, 0)

    def test_ff_8f_c6_movsxd_lea_movsx(self):
        # push rbx (ff f3) / pop rax; inc/dec preserve CF for jb.
        for out in both(bytes.fromhex("fff358c3"), {3: 0x1234}):
            self.assertEqual(out[0], 0x1234)
        code = bytes.fromhex("83f801ffc3" "7205" "b801000000" "c3")
        for out in both(code, {0: 0, 3: 0xFFFFFFFF}):
            self.assertEqual((out[0], out[3]), (0, 0))
        # jmp rbx over a mov (ff e3 is 2 bytes, mov is 5, ret at +7).
        code = bytes.fromhex("ffe3b801000000c3")
        for out in both(code, {3: ENTRY + 7}):
            self.assertEqual(out[0], 0)
        # pop [rbx] then mov rax, [rbx]: needs a mapped slot, so use
        # the stack itself as the slot on both machines.
        poll_m = run_poll(bytes.fromhex("50" "8f03" "488b03" "c3"),
                          {0: 0xABCD, 3: poll.STACK_TOP - 0x100})
        self.assertEqual(poll_m.reg[0], 0xABCD)
        peer_m = run_peer(bytes.fromhex("50" "8f03" "488b03" "c3"),
                          {0: 0xABCD, 3: peer.STACK_TOP - 0x100})
        self.assertEqual(peer_m.regs[0], 0xABCD)
        # mov bl, 0x7f (c6), mov bl via b3, movsxd rax, ebx, lea eax.
        for out in both(bytes.fromhex("c6c37fc3"), {3: 0x1122334455667788}):
            self.assertEqual(out[3], 0x112233445566777F)
        for out in both(bytes.fromhex("b37fc3"), {3: 0x1122334455667788}):
            self.assertEqual(out[3], 0x112233445566777F)
        for out in both(bytes.fromhex("4863c3c3"), {3: 0x80000000}):
            self.assertEqual(out[0], 0xFFFFFFFF80000000)
        for out in both(bytes.fromhex("8d03c3"), {3: 0x1122334455667788}):
            self.assertEqual(out[0], 0x55667788)
        # movsx eax, bl / movzx eax, bx / movsx rax, bx.
        for out in both(bytes.fromhex("0fbec3c3"), {3: 0x80}):
            self.assertEqual(out[0], 0xFFFFFF80)
        for out in both(bytes.fromhex("0fb7c3c3"), {3: 0x12345678}):
            self.assertEqual(out[0], 0x5678)
        for out in both(bytes.fromhex("480fbfc3c3"), {3: 0x8000}):
            self.assertEqual(out[0], 0xFFFFFFFFFFFF8000)

    def test_alu_imm_and_adc_sbb(self):
        # or eax, imm32 (81), and al, imm8 (80), adc/sbb through CF.
        for out in both(bytes.fromhex("81c80000f000c3"), {0: 0x0F}):
            self.assertEqual(out[0], 0xF0000F)
        for out in both(bytes.fromhex("80e00fc3"), {0: 0xF5}):
            self.assertEqual(out[0] & 0xFF, 0x05)
        for out in both(bytes.fromhex("83f80111d8c3"), {0: 0, 3: 5}):
            self.assertEqual(out[0], 6)
        for out in both(bytes.fromhex("83f80119d8c3"), {0: 0, 3: 5}):
            self.assertEqual(out[0], 0xFFFFFFFA)


if __name__ == "__main__":
    unittest.main()
