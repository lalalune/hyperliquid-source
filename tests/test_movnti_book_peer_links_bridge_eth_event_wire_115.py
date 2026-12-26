import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import book_peer_links_115 as book  # noqa: E402
import bridge_eth_event_wire_115 as bridge  # noqa: E402

VA = 0x1000
MODULES = (book, bridge)


class Memory:
    def __init__(self):
        self.data = {}

    def read(self, va, n):
        return int.from_bytes(
            bytes(self.data.get(va + i, 0) for i in range(n)), "little")

    def bytes_at(self, va, n):
        return bytes(self.data.get(va + i, 0) for i in range(n))

    def write(self, va, n, val):
        for i in range(n):
            self.data[va + i] = (val >> (8 * i)) & 0xFF


def decode(mod, code):
    blob = code.ljust(16, b"\x90")
    return mod.decode(lambda va, n: blob[va - VA:va - VA + n], VA)


def run(mod, code, rcx=0, rdx=0x2000):
    row = decode(mod, code)
    emu = mod.Machine.__new__(mod.Machine)
    emu.regs = [0] * 16
    emu.regs[1] = rcx
    emu.regs[2] = rdx
    emu.xmm = [0xA5] * 16
    emu.memory = Memory()
    emu.memory.write(rdx, 16, 0xFF << 64 | (1 << 64) - 1)
    emu.cf = emu.zf = emu.sf = emu.of = emu.pf = emu.af = True
    emu.step(row)
    return emu, row


class MovntiTests(unittest.TestCase):
    def test_decode_forms_and_invalid_rejected(self):
        for mod in MODULES:
            # movnti [rdx], ecx / movnti [rdx], rcx (REX.W)
            row = decode(mod, bytes.fromhex("0fc30a"))
            self.assertEqual((row.op, row.width, row.size),
                             ("movnti", 4, 3))
            row = decode(mod, bytes.fromhex("480fc30a"))
            self.assertEqual((row.op, row.width, row.size),
                             ("movnti", 8, 4))
            # register form is #UD; 66/F2/F3 prefixes stay undecodable
            for code in ("0fc3ca", "660fc30a", "f20fc30a", "f30fc30a",
                         "480fc3ca"):
                with self.assertRaises(mod.EvidenceError):
                    decode(mod, bytes.fromhex(code))
            # sibling mov store still decodes
            self.assertEqual(decode(mod, bytes.fromhex("890a")).op, "mov")

    def test_store32_leaves_upper_bytes_and_flags(self):
        for mod in MODULES:
            emu, _ = run(mod, bytes.fromhex("0fc30a"),
                         rcx=0x1122334455667788)
            self.assertEqual(emu.memory.read(0x2000, 4), 0x55667788)
            # bytes above the dword store untouched
            self.assertEqual(emu.memory.read(0x2004, 4), 0xFFFFFFFF)
            self.assertTrue(emu.cf and emu.zf and emu.sf
                            and emu.of and emu.pf and emu.af)

    def test_store64_full_qword(self):
        for mod in MODULES:
            emu, _ = run(mod, bytes.fromhex("480fc30a"),
                         rcx=0x1122334455667788, rdx=0x3000)
            self.assertEqual(emu.memory.read(0x3000, 8),
                             0x1122334455667788)
            self.assertEqual(emu.regs[1], 0x1122334455667788)


if __name__ == "__main__":
    unittest.main()
