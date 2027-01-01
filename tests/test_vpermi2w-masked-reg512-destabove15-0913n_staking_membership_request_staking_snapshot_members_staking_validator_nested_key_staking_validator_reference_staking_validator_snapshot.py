import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_membership_request115  # noqa: E402
import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
MODULES = [staking_membership_request115, staking_snapshot_members115, staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115]
class FakeMemory:
    def __init__(self): self.mem = {}
    def write(self, addr, count, value):
        for i in range(count): self.mem[addr + i] = (value >> (8 * i)) & 0xFF
    def read(self, addr, count):
        return int.from_bytes(bytes(self.mem.get(addr + i, 0) for i in range(count)), "little")
def dec(mod, raw):
    data = bytes(raw).ljust(16, bytes([0x90]))
    return mod.decode(lambda va, n: data[va:va + n], 0)
def machine(mod, k=None, zmm=None):
    m = mod.Machine.__new__(mod.Machine)
    m.regs = [0] * 16; m.xmm = [0] * 32; m.zmm = [0] * 32; m.k = [0] * 8
    m.memory = FakeMemory(); m.intercepts = {}
    m.cf = m.zf = m.sf = m.of = m.pf = m.af = False
    for i, v in (zmm or {}).items():
        m.zmm[i] = v; m.xmm[i] = v & ((1 << 128) - 1)
    for i, v in (k or {}).items(): m.k[i] = v
    return m
def pack(vals):
    out = 0
    for i, v in enumerate(vals): out |= (v & 0xFFFF) << (16 * i)
    return out
OLD = [4096, 4097, 4098, 4099, 4100, 4101, 4102, 4103, 4104, 4105, 4106, 4107, 4108, 4109, 4110, 4111, 4112, 4113, 4114, 4115, 4116, 4117, 4118, 4119, 4120, 4121, 4122, 4123, 4124, 4125, 4126, 4127]
S2 = [8192, 8193, 8194, 8195, 8196, 8197, 8198, 8199, 8200, 8201, 8202, 8203, 8204, 8205, 8206, 8207, 8208, 8209, 8210, 8211, 8212, 8213, 8214, 8215, 8216, 8217, 8218, 8219, 8220, 8221, 8222, 8223]
IDX = [65472, 16, 27, 65493, 49, 60, 65514, 18, 29, 65535, 51, 62, 65492, 20, 31, 65513, 53, 0, 65534, 22, 33, 65491, 55, 2, 65512, 24, 35, 65533, 57, 4, 65490, 26]
def model(idx, table1, table2, old, mask, z):
    out = []
    for lane in range(32):
        if mask >> lane & 1:
            sel = idx[lane] & 0x3F
            out.append((table2 if sel >> 5 else table1)[sel & 31])
        elif z: out.append(0)
        else: out.append(old[lane])
    return pack(out)
class MaskedReg512DestAbove15(unittest.TestCase):
    def test_decode(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for raw, a, b, cc, size in [([98, 226, 213, 74, 117, 204], 17, ('x', 4), 82, 6), ([98, 226, 213, 202, 117, 204], 17, ('x', 4), 90, 6), ([98, 34, 221, 199, 117, 252], 31, ('x', 20), 335, 6), ([98, 226, 253, 73, 117, 192], 16, ('x', 0), 1, 6), ([98, 130, 213, 74, 117, 207], 17, ('x', 31), 82, 6), ([98, 34, 253, 67, 117, 192], 24, ('x', 16), 259, 6), ([98, 66, 181, 205, 117, 201], 25, ('x', 9), 157, 6), ([98, 162, 245, 70, 117, 225], 20, ('x', 17), 278, 6), ([98, 162, 245, 66, 117, 201], 17, ('x', 17), 274, 6), ([98, 2, 157, 68, 117, 244], 30, ('x', 28), 452, 6)]:
                    r = dec(mod, raw)
                    self.assertEqual((r.op, r.a, r.b, r.width, r.cc, r.size), ("vpermi2w", ("x", a), b, 64, cc, size))
                bad = []
                for idx, val in [(1, 224), (1, 225), (1, 227), (1, 242), (2, 85), (2, 209), (2, 212), (2, 214), (2, 215), (3, 10), (3, 42), (3, 106), (3, 72), (3, 90), (4, 116), (4, 118), (4, 125), (4, 0), (4, 255), (5, 12), (5, 76), (5, 140)]:
                    b = list([98, 226, 213, 74, 117, 204]); b[idx] = val; bad.append(b)
                bad.append([0x66] + [98, 226, 213, 74, 117, 204]); bad.append([0x48] + [98, 226, 213, 74, 117, 204])
                for raw in bad:
                    with self.assertRaises(Exception): dec(mod, raw)
    def test_execute(self):
        for mod in MODULES:
            with self.subTest(module=mod.__name__):
                for mask in [0, 4294967295, 2863311530, 1431655765, 2147483649, 1010580540, 8589934591]:
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(IDX), 4: pack(S2)})
                    m.step(dec(mod, [98, 226, 213, 74, 117, 204]))
                    self.assertEqual(m.zmm[17], model(IDX, OLD, S2, OLD, mask, 0), hex(mask))
                    self.assertEqual(m.xmm[17], model(IDX, OLD, S2, OLD, mask, 0) & ((1 << 128) - 1), hex(mask))
                    m = machine(mod, k={2: mask}, zmm={17: pack(OLD) | (0xFF << 512), 5: pack(IDX), 4: pack(S2)})
                    m.step(dec(mod, [98, 226, 213, 202, 117, 204]))
                    self.assertEqual(m.zmm[17], model(IDX, OLD, S2, OLD, mask, 1), hex(mask))
                # alias dest=index=source (case 8): all tables/index are IDX
                m = machine(mod, k={2: 0xB0B0B0B0}, zmm={17: pack(IDX)})
                m.step(dec(mod, [98, 162, 245, 66, 117, 201]))
                self.assertEqual(m.zmm[17], model(IDX, IDX, IDX, IDX, 0xB0B0B0B0, 0))
                # dest25, index=source=zmm9=IDX, zeroing k5
                m = machine(mod, k={5: 0xC0C0C0C0}, zmm={25: pack(OLD), 9: pack(IDX)})
                m.step(dec(mod, [98, 66, 181, 205, 117, 201]))
                self.assertEqual(m.zmm[25], model(IDX, OLD, IDX, OLD, 0xC0C0C0C0, 1))
                # dest31, index=source=zmm20=IDX, zeroing k7
                m = machine(mod, k={7: 0xF0F0F0F0}, zmm={31: pack(OLD), 20: pack(IDX)})
                m.step(dec(mod, [98, 34, 221, 199, 117, 252]))
                self.assertEqual(m.zmm[31], model(IDX, OLD, IDX, OLD, 0xF0F0F0F0, 1))
    def test_anchors(self):
        # bit5 table select: 0->old dest table, 32->source table;
        # 31->old[31], 63->source[31]; upper index bits ignored.
        for mod in MODULES:
            idx = [0, 32, 31, 63, 0xFF20, 0xFFFF] + [0] * 26
            m = machine(mod, k={2: 0x3F}, zmm={17: pack(OLD), 5: pack(idx), 4: pack(S2)})
            m.step(dec(mod, [98, 226, 213, 74, 117, 204]))
            got = [(m.zmm[17] >> (16 * i)) & 0xFFFF for i in range(6)]
            self.assertEqual(got, [OLD[0], S2[0], OLD[31], S2[31], S2[0], S2[31]])
            self.assertEqual((m.zmm[17] >> (16 * 6)) & 0xFFFF, OLD[6])  # merge
if __name__ == "__main__": unittest.main()
