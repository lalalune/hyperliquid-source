import math, pathlib, struct, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import node_runtime_clap_arg_display_115 as target  # noqa: E402

def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, n: data[va - 0x1000:va - 0x1000 + n]

def make():
    machine = target.Machine.__new__(target.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.cf = machine.zf = machine.sf = machine.of = machine.pf = False
    machine.df = False
    return machine

def lanes(value, size):
    return [(value >> shift) & ((1 << (8 * size)) - 1)
            for shift in range(0, 128, 8 * size)]

def pack(values, size):
    return sum((value & ((1 << (8 * size)) - 1)) << (8 * size * index)
               for index, value in enumerate(values))

def f32(x):
    return struct.unpack("<I", struct.pack("<f", x))[0]

def f64(x):
    return struct.unpack("<Q", struct.pack("<d", x))[0]

class Mem:
    def __init__(self, store=None):
        self.store = dict(store) if store else dict()
    def write(self, addr, count, value):
        self.store[addr] = value & ((1 << (8 * count)) - 1)
    def read(self, addr, count):
        return self.store.get(addr, 0) & ((1 << (8 * count)) - 1)
    def bytes_at(self, addr, count):
        return self.read(addr, count).to_bytes(count, "little")

class AmxTests(unittest.TestCase):
    def cfg(self, machine, rows=2, colsb=4):
        cfg = bytearray(64)
        cfg[0] = 1
        for tile in range(8):
            cfg[16 + 2 * tile:18 + 2 * tile] = colsb.to_bytes(2, "little")
            cfg[32 + tile] = rows
        machine.memory = Mem({0x2000: int.from_bytes(cfg, "little")})
        machine.regs[0] = 0x2000
        return bytes(cfg)
    def test_ldtilecfg_sttilecfg_tilerelease(self):
        machine = make()
        cfg = self.cfg(machine)
        row = target.decode(window([0xC4, 0xE2, 0x78, 0x49, 0x00]), 0x1000)
        self.assertEqual(row.op, "ldtilecfg")
        machine.step(row)
        self.assertEqual(machine.tilecfg, cfg)
        machine.regs[0] = 0x3000
        row = target.decode(window([0xC4, 0xE2, 0x79, 0x49, 0x00]), 0x1000)
        self.assertEqual(row.op, "sttilecfg")
        machine.step(row)
        stored = bytes(machine.memory.store[0x3000 + i] for i in range(64))
        self.assertEqual(stored, cfg)
        machine.step(target.decode(window([0xC4, 0xE2, 0x78, 0x49, 0xC0]), 0x1000))
        self.assertEqual(machine.tilecfg, bytes(64))
    def test_tileloadd_tilestored_stride(self):
        machine = make()
        self.cfg(machine)
        machine.step(target.decode(window([0xC4, 0xE2, 0x78, 0x49, 0x00]), 0x1000))
        machine.memory.store[0x4000] = 0x04030201
        machine.memory.store[0x4010] = 0x08070605
        machine.regs[0] = 0x4000
        machine.regs[1] = 0x10
        row = target.decode(window([0xC4, 0xE2, 0x7B, 0x4B, 0x0C, 0x08]), 0x1000)
        self.assertEqual(row.op, "tileloadd")
        machine.step(row)
        self.assertEqual(machine.tiles[1], [bytes([1, 2, 3, 4]), bytes([5, 6, 7, 8])])
        machine.regs[0] = 0x5000
        row = target.decode(window([0xC4, 0xE2, 0x7A, 0x4B, 0x0C, 0x08]), 0x1000)
        self.assertEqual(row.op, "tilestored")
        machine.step(row)
        self.assertEqual(machine.memory.bytes_at(0x5000, 4), bytes([1, 2, 3, 4]))
        self.assertEqual(machine.memory.bytes_at(0x5010, 4), bytes([5, 6, 7, 8]))
    def test_tdpbf16ps_accumulates(self):
        machine = make()
        self.cfg(machine, rows=1, colsb=16)
        machine.step(target.decode(window([0xC4, 0xE2, 0x78, 0x49, 0x00]), 0x1000))
        def bf16_row(values):
            return b"".join((f32(v) >> 16).to_bytes(2, "little") for v in values)
        machine.tiles[1] = [bf16_row([1.0, 2.0] + [0.0] * 6)]
        machine.tiles[2] = [bf16_row([3.0, 4.0] + [0.0] * 6)]
        machine.tiles[0] = [struct.pack("<4f", 100.0, 0.0, 0.0, 0.0)]
        row = target.decode(window([0xC4, 0xE2, 0x6A, 0x5C, 0xC1]), 0x1000)
        self.assertEqual(row.op, "tdpbf16ps")
        machine.step(row)
        self.assertEqual(struct.unpack("<4f", machine.tiles[0][0]),
                         (111.0, 0.0, 0.0, 0.0))

if __name__ == "__main__":
    unittest.main()
