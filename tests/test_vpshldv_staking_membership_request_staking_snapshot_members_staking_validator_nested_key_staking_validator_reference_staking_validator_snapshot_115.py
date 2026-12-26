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


def run(mod, raw, xmm, regs=None, mem=None):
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
    for addr, value in (mem or {}).items():
        machine.memory.write(addr, 16, value)
    machine.step(dec(mod, raw))
    return machine


# dest xmm1 (old value is a data input), source xmm2 (vvvv),
# counts xmm3 (r/m).
CASES = {'vpshldvw': [0x62, 0xF2, 0xED, 0x08, 0x70, 0xCB],
         'vpshldvd': [0x62, 0xF2, 0x6D, 0x08, 0x71, 0xCB],
         'vpshldvq': [0x62, 0xF2, 0xED, 0x08, 0x71, 0xCB],
         'vpshrdvw': [0x62, 0xF2, 0xED, 0x08, 0x72, 0xCB],
         'vpshrdvd': [0x62, 0xF2, 0x6D, 0x08, 0x73, 0xCB],
         'vpshrdvq': [0x62, 0xF2, 0xED, 0x08, 0x73, 0xCB]}


def pack(size, lanes):
    value = 0
    for i, lane in enumerate(lanes):
        value |= (lane & ((1 << (8 * size)) - 1)) << (8 * size * i)
    return value


class FunnelShiftTests(unittest.TestCase):
    def test_decode(self):
        for op, raw in CASES.items():
            for mod in MODS:
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.a, ("x", 1))
                    self.assertEqual(row.b, ("x", 3))
                    self.assertEqual(row.cc, 2)
                    self.assertEqual(row.size, 6)
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                # Extended dest/source/count registers.
                row = dec(mod, [0x62, 0x52, 0xAD, 0x08, 0x70, 0xCB])
                self.assertEqual(row.a, ("x", 9))
                self.assertEqual(row.b, ("x", 11))
                self.assertEqual(row.cc, 10)
                # Memory counts, and EVEX disp8 scaled by 16.
                row = dec(mod, [0x62, 0xF2, 0xED, 0x08, 0x73, 0x08])
                self.assertEqual(row.b, ("m", 0, None, 1, 0, False))
                row = dec(mod, [0x62, 0xF2, 0x6D, 0x08, 0x71,
                                0x48, 0x01])
                self.assertEqual(row.b, ("m", 0, None, 1, 16, False))
                self.assertEqual(row.size, 7)
                # Masked, zeroing, broadcast, 256-bit, wrong W
                # for a word form, wrong pp/mm, and a source
                # above xmm15 are rejected.
                for raw in ([0x62, 0xF2, 0xED, 0x09, 0x70, 0xCB],
                            [0x62, 0xF2, 0xED, 0x88, 0x70, 0xCB],
                            [0x62, 0xF2, 0xED, 0x18, 0x70, 0xCB],
                            [0x62, 0xF2, 0xED, 0x28, 0x70, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0x70, 0xCB],
                            [0x62, 0xF2, 0xEC, 0x08, 0x70, 0xCB],
                            [0x62, 0xF1, 0xED, 0x08, 0x70, 0xCB],
                            [0x62, 0xF2, 0xED, 0x00, 0x70, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Word form, hardware-checked: counts 16/17 wrap to
        # 0/1 (count masked to 4 bits).
        old_w = pack(2, [0x1111, 0x2222, 0x3333, 0x4444,
                         0x5555, 0x6666, 0x7777, 0x8888])
        src_w = pack(2, [0xAAAA, 0xBBBB, 0xCCCC, 0xDDDD,
                         0xEEEE, 0xFFFF, 0x9999, 0x1234])
        cnt_w = pack(2, [0, 1, 2, 4, 8, 15, 16, 17])
        old_d = pack(4, [0x11111111, 0x22222222,
                         0x33333333, 0x44444444])
        src_d = pack(4, [0xAAAAAAAA, 0xBBBBBBBB,
                         0xCCCCCCCC, 0xDDDDDDDD])
        cnt_d = pack(4, [0, 1, 8, 31])
        old_q = pack(8, [0x1111111111111111, 0x2222222222222222])
        src_q = pack(8, [0xAAAAAAAAAAAAAAAA, 0xBBBBBBBBBBBBBBBB])
        cnt_q = pack(8, [4, 63])
        expect = {
            'vpshldvw': (old_w, src_w, cnt_w, pack(2, [
                0x1111, 0x4445, 0xCCCF, 0x444D,
                0x55EE, 0x7FFF, 0x7777, 0x1110])),
            'vpshrdvw': (old_w, src_w, cnt_w, pack(2, [
                0x1111, 0x9111, 0x0CCC, 0xD444,
                0xEE55, 0xFFFE, 0x7777, 0x4444])),
            'vpshldvd': (old_d, src_d, cnt_d, pack(4, [
                0x11111111, 0x44444445, 0x333333CC, 0x6EEEEEEE])),
            'vpshrdvd': (old_d, src_d, cnt_d, pack(4, [
                0x11111111, 0x91111111, 0xCC333333, 0xBBBBBBBA])),
            'vpshldvq': (old_q, src_q, cnt_q, pack(8, [
                0x111111111111111A, 0x5DDDDDDDDDDDDDDD])),
            'vpshrdvq': (old_q, src_q, cnt_q, pack(8, [
                0xA111111111111111, 0x7777777777777776])),
        }
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for op, (old, src, cnt, want) in expect.items():
                    m = run(mod, CASES[op], {1: old, 2: src, 3: cnt})
                    self.assertEqual(m.xmm[1], want, op)
                # Counts from memory at [rax+16] (scaled disp8).
                m = run(mod, [0x62, 0xF2, 0x6D, 0x08, 0x71,
                              0x48, 0x01],
                        {1: old_d, 2: src_d}, {0: 0x1000},
                        {0x1010: cnt_d})
                self.assertEqual(m.xmm[1],
                                 expect['vpshldvd'][3])

if __name__ == "__main__":
    unittest.main()
