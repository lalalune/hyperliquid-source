"""Accumulator-immediate widths and legacy high-byte registers (#115).

transport_peer_count_115 decoded only the AX/EAX/RAX accumulator
immediate form (&7 == 5), refusing the AL, imm8 form (&7 == 4,
e.g. 3c 01 cmp al, 1), both TEST accumulator forms (a8/a9), and
MOV DL/BL, imm8 (b2/b3); its byte-register check also covered only
the ModRM r/m operand, so 88 e0 (mov al, ah) read the low byte of
RSP instead of refusing the AH spelling like the r/m side does.

transport_poll_shells_115 read an imm32 for every B8+rd form, so
66 b8 34 12 (mov ax, 0x1234) swallowed the next two bytes and
48 b8 <imm64> (movabs) was truncated at four bytes; CMP AX, imm16
(66 3d) likewise read an imm32, TEST AX/EAX/RAX (a9) was missing,
and no byte form refused AH/CH/DH/BH (88 e0, 0f b6 c4).
"""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import transport_peer_count_115 as peer  # noqa: E402
import transport_poll_shells_115 as poll  # noqa: E402

VA = 0x1000


def peer_decode(hexbytes):
    return peer.decode(bytes.fromhex(hexbytes), VA, VA)


class PeerCountTest(unittest.TestCase):
    def test_al_imm8_accumulator(self):
        ins = peer_decode("3c01")  # cmp al, 1
        self.assertEqual((ins.op, ins.width, ins.size), ("cmp", 1, 2))
        self.assertEqual((ins.a, ins.b), (("r", 0), ("i", 1)))
        m = peer.Machine(None, [])
        m.fresh()
        m.regs[0] = 0x100  # al == 0, cmp al, 1 borrows
        m.step(ins)
        self.assertEqual((m.f["z"], m.f["c"]), (0, 1))
        ins = peer_decode("04ff")  # add al, -1
        self.assertEqual((ins.op, ins.width, ins.size, ins.b),
                         ("add", 1, 2, ("i", 0xFF)))
        m.regs[0] = 0x102
        m.step(ins)
        self.assertEqual(m.regs[0], 0x101)

    def test_test_accumulator(self):
        ins = peer_decode("a880")  # test al, 0x80
        self.assertEqual((ins.op, ins.width, ins.size, ins.b),
                         ("test", 1, 2, ("i", 0x80)))
        ins = peer_decode("66a93412")  # test ax, 0x1234
        self.assertEqual((ins.op, ins.width, ins.size, ins.b),
                         ("test", 2, 4, ("i", 0x1234)))
        ins = peer_decode("48a9ffffffff")  # test rax, -1 (imm32 sign-extended)
        self.assertEqual((ins.op, ins.width, ins.size, ins.b),
                         ("test", 8, 6, ("i", -1)))

    def test_mov_r8_imm8(self):
        ins = peer_decode("b27f")  # mov dl, 0x7f
        self.assertEqual((ins.op, ins.width, ins.size, ins.a, ins.b),
                         ("mov", 1, 2, ("r", 2), ("i", 0x7F)))
        ins = peer_decode("40b401")  # mov spl, 1 (any REX makes B4 spl)
        self.assertEqual((ins.a, ins.b), (("r", 4), ("i", 1)))
        with self.assertRaises(peer.EvidenceError):
            peer_decode("b401")  # mov ah, 1: legacy high byte, refused

    def test_high_byte_reg_field_refused(self):
        for hexbytes in ("88e0", "00e0", "84e0"):  # mov/add/test al, ah
            with self.assertRaises(peer.EvidenceError):
                peer_decode(hexbytes)
        ins = peer_decode("4088e0")  # mov al, spl with a REX prefix
        self.assertEqual((ins.a, ins.b), (("r", 0), ("r", 4)))


class PollShellsTest(unittest.TestCase):
    def test_mov_r_imm_widths(self):
        ins = poll.decode(bytes.fromhex("66b83412"), VA)  # mov ax, 0x1234
        self.assertEqual((ins.op, ins.size, ins.length, ins.a, ins.b),
                         ("mov", 2, 4, ("r", 0), ("i", 0x1234)))
        ins = poll.decode(bytes.fromhex("b878563412"), VA)  # mov eax, imm32
        self.assertEqual((ins.size, ins.length, ins.b),
                         (4, 5, ("i", 0x12345678)))
        ins = poll.decode(bytes.fromhex("48b8" + "8877665544332211"), VA)
        self.assertEqual((ins.size, ins.length, ins.b),
                         (8, 10, ("i", 0x1122334455667788)))

    def test_cmp_test_accumulator_widths(self):
        ins = poll.decode(bytes.fromhex("663d3412"), VA)  # cmp ax, 0x1234
        self.assertEqual((ins.op, ins.size, ins.length, ins.b),
                         ("cmp", 2, 4, ("i", 0x1234)))
        ins = poll.decode(bytes.fromhex("66a93412"), VA)  # test ax, 0x1234
        self.assertEqual((ins.op, ins.size, ins.length, ins.b),
                         ("test", 2, 4, ("i", 0x1234)))
        ins = poll.decode(bytes.fromhex("48a9ffffffff"), VA)  # test rax, -1
        self.assertEqual((ins.op, ins.size, ins.length, ins.b),
                         ("test", 8, 6, ("i", (1 << 64) - 1)))

    def test_high_byte_refused(self):
        # mov al, ah / and al, ah / movzx eax, ah / setb ah
        for hexbytes in ("88e0", "20e0", "0fb6c4", "0f92c4"):
            with self.assertRaises(ValueError):
                poll.decode(bytes.fromhex(hexbytes), VA)
        ins = poll.decode(bytes.fromhex("4088e0"), VA)  # mov al, spl
        self.assertEqual((ins.op, ins.a, ins.b), ("mov", ("r", 0), ("r", 4)))


if __name__ == "__main__":
    unittest.main()
