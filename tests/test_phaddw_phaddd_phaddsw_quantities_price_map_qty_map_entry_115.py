import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import quantities_price_map_115  # noqa: E402
import qty_map_entry_115  # noqa: E402

MODULES = (quantities_price_map_115, qty_map_entry_115)
# Signed word lanes; adjacent pairs exercise wrap (0x7FFF+1,
# -32768 + -1) and both saturation ends for phaddsw.
LEFT_W = [2, 0xFFFD, 0x7FFF, 1, 0x8000, 0xFFFF, 100, 200]
RIGHT_W = [0x8000, 0x8000, 5, 0xFFFB, 0, 0, 0x7FFF, 0x7FFF]
# Signed dword lanes, incl. 0x7FFFFFFF+1 wrap.
LEFT_D = [3, 0xFFFFFFFC, 0x7FFFFFFF, 1]
RIGHT_D = [0x80000000, 0xFFFFFFFF, 10, 0xFFFFFFF6]


def pack(lanes, bits):
    return sum(lane << (bits * i) for i, lane in enumerate(lanes))


def signed(lane, bits):
    return lane - (1 << bits) if lane >> (bits - 1) else lane


def expected(op):
    if op == "phaddd":
        lanes = [signed(a, 32) + signed(b, 32)
                 for a, b in zip(LEFT_D[::2], LEFT_D[1::2])]
        lanes += [signed(a, 32) + signed(b, 32)
                  for a, b in zip(RIGHT_D[::2], RIGHT_D[1::2])]
        return pack([lane & 0xFFFFFFFF for lane in lanes], 32)
    lanes = []
    for src in (LEFT_W, RIGHT_W):
        for a, b in zip(src[::2], src[1::2]):
            total = signed(a, 16) + signed(b, 16)
            if op == "phaddsw":
                total = min(0x7FFF, max(-0x8000, total))
            lanes.append(total & 0xFFFF)
    return pack(lanes, 16)


def decode(module, hex_bytes):
    data = bytes.fromhex(hex_bytes) + b"\x00" * 8
    return module.decode(lambda va, count: data[:count], 0)


class FakeMemory:
    def bytes_at(self, address, count):
        assert address == 0x4000 and count == 16
        return pack(RIGHT_W, 16).to_bytes(16, "little")


def run(module, hex_bytes, memory_source=False):
    row = decode(module, hex_bytes)
    machine = module.Machine.__new__(module.Machine)
    machine.regs = [0] * 16
    machine.regs[1] = 0x4000
    machine.xmm = [0] * 16
    machine.xmm[0] = pack(LEFT_D, 32) if row.op == "phaddd" \
        else pack(LEFT_W, 16)
    machine.xmm[1] = pack(RIGHT_D, 32) if row.op == "phaddd" \
        else pack(RIGHT_W, 16)
    machine.memory = FakeMemory() if memory_source else None
    machine.cf = machine.zf = machine.sf = True
    machine.of = machine.pf = machine.af = False
    machine.step(row)
    return row, machine


class PhaddTests(unittest.TestCase):
    def test_decode_and_reject_invalid_forms(self):
        cases = {"660f3801c1": "phaddw", "660f3802c1": "phaddd",
                 "660f3803c1": "phaddsw"}
        for module in MODULES:
            for hex_bytes, op in cases.items():
                row = decode(module, hex_bytes)
                self.assertEqual((row.op, row.a, row.b, row.size),
                                 (op, ("x", 0), ("x", 1), 5),
                                 (module.__name__, hex_bytes))
            self.assertEqual(decode(module, "66440f3801c1").a, ("x", 8))
            self.assertEqual(decode(module, "66410f3802c1").b, ("x", 9))
            self.assertEqual(decode(module, "660f380301").a, ("x", 0))
            # 66 required; F2/F3 and neighbouring 0F38 opcodes
            # (pmaddubsw 04, phsubw 05) stay undecodable here.
            for hex_bytes in ("0f3801c1", "f2660f3801c1",
                              "f3660f3803c1", "660f3804c1",
                              "660f3805c1"):
                with self.assertRaises(module.EvidenceError,
                                       msg=(module.__name__, hex_bytes)):
                    decode(module, hex_bytes)
            self.assertEqual(decode(module, "660f75c1").op, "pcmpeqw")
            self.assertEqual(decode(module, "660f63c1").op, "packsswb")

    def test_execute_horizontal_adds(self):
        for module in MODULES:
            for hex_bytes, op in (("660f3801c1", "phaddw"),
                                  ("660f3802c1", "phaddd"),
                                  ("660f3803c1", "phaddsw")):
                _, machine = run(module, hex_bytes)
                self.assertEqual(machine.xmm[0], expected(op),
                                 (module.__name__, op))
                self.assertTrue(machine.cf and machine.zf and machine.sf)
                self.assertFalse(machine.of or machine.pf or machine.af)
            _, machine = run(module, "660f380301", memory_source=True)
            self.assertEqual(machine.xmm[0], expected("phaddsw"),
                             module.__name__)
        # Wrap vs saturate split: 0x7FFF+1 wraps to 0x8000 for
        # phaddw but saturates to 0x7FFF for phaddsw; -32768 + -1
        # wraps to 0x7FFF but saturates to 0x8000.
        self.assertEqual((expected("phaddw") >> 16) & 0xFFFF, 0x8000)
        self.assertEqual((expected("phaddsw") >> 16) & 0xFFFF, 0x7FFF)
        self.assertEqual((expected("phaddw") >> 32) & 0xFFFF, 0x7FFF)
        self.assertEqual((expected("phaddsw") >> 32) & 0xFFFF, 0x8000)


if __name__ == "__main__":
    unittest.main()
