import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import staking_membership_request115  # noqa: E402
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402

MODS = (staking_membership_request115, staking_snapshot_members115, staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115,)
# FIPS-197 AES-128 example: key 000102..0f, plaintext
# 00112233445566778899aabbccddeeff, ciphertext
# 69c4e0d86a7b0430d8cdb78070b4c55a. Round keys below are the
# standard key expansion of that key (little-endian xmm values).
ROUND_KEYS = [20011376718272490338853433276725592320, 338240087280276490283515293347412749014, 338554313862675136502314858531653653174, 87393678455047283580646058728327806902, 337026918305654403653962228938485266247, 226150300582998402712334277857310386748, 142391663636452354285237593080654149982, 51511018767785168022155343213280426260, 279775227133247467867874847212419105607, 104464728024802506884045862324923439444, 262108023706239913826246794273537986835]
ENC = {"aesimc": [0x66, 0x0F, 0x38, 0xDB, 0xC1],
       "aesenc": [0x66, 0x0F, 0x38, 0xDC, 0xC1],
       "aesenclast": [0x66, 0x0F, 0x38, 0xDD, 0xC1],
       "aesdec": [0x66, 0x0F, 0x38, 0xDE, 0xC1],
       "aesdeclast": [0x66, 0x0F, 0x38, 0xDF, 0xC1]}

class FakeMemory:
    def __init__(self):
        self.mem = {}
    def write(self, addr, count, value):
        for i in range(count):
            self.mem[addr + i] = (value >> (8 * i)) & 0xFF
    def read(self, addr, count):
        return int.from_bytes(bytes(self.mem.get(addr + i, 0)
                                    for i in range(count)), "little")
    def bytes_at(self, addr, count):
        return bytes(self.mem.get(addr + i, 0) for i in range(count))


def dec(mod, raw):
    data = bytes(raw).ljust(16, b"\x90")
    return mod.decode(lambda va, n: data[va:va + n], 0)


def run(mod, raw, xmm, regs=None):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.memory = FakeMemory()
    machine.intercepts = {}
    machine.cf = machine.zf = machine.sf = machine.of = False
    machine.pf = machine.af = False
    for index, value in xmm.items():
        machine.xmm[index] = value
    for index, value in (regs or {}).items():
        machine.regs[index] = value
    machine.step(dec(mod, raw))
    return machine


class AesNiTests(unittest.TestCase):
    def test_decode(self):
        for op, raw in ENC.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    self.assertEqual(dec(mod, raw).op, op)

    def test_zero_state_rounds(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for op in ("aesenc", "aesenclast"):
                    m = run(mod, ENC[op], {0: 0, 1: 0})
                    self.assertEqual(m.xmm[0],
                                     int.from_bytes(b"\x63" * 16,
                                                    "little"))
                for op in ("aesdec", "aesdeclast"):
                    m = run(mod, ENC[op],
                            {0: int.from_bytes(b"\x63" * 16, "little"),
                             1: 0})
                    self.assertEqual(m.xmm[0], 0)
                m = run(mod, ENC["aesimc"], {1: 1})
                self.assertEqual(m.xmm[0], 0x0B0D090E)

    def test_fips197_full_encrypt(self):
        plain = int.from_bytes(
            bytes.fromhex("00112233445566778899aabbccddeeff"),
            "little")
        cipher = int.from_bytes(
            bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a"),
            "little")
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                m = run(mod, ENC["aesenc"],
                        {0: plain ^ ROUND_KEYS[0], 1: ROUND_KEYS[1]})
                for rnd in range(2, 10):
                    m.xmm[1] = ROUND_KEYS[rnd]
                    m.step(dec(mod, ENC["aesenc"]))
                m.xmm[1] = ROUND_KEYS[10]
                m.step(dec(mod, ENC["aesenclast"]))
                self.assertEqual(m.xmm[0], cipher)

if __name__ == "__main__":
    unittest.main()
