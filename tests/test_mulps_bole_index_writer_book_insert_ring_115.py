import pathlib, struct, sys, types, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import bole_index_writer_115 as bole  # noqa: E402
import book_insert_ring_115 as ring  # noqa: E402
VA = 0x1000
MODULES = (bole, ring)
def f32bits(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]
def pack_lanes(values):
    return sum(f32bits(v) << (32 * i) for i, v in enumerate(values))
def pack_bits(lanes):
    return sum(lane << (32 * i) for i, lane in enumerate(lanes))
def decode(mod, code):
    blob = code.ljust(16, b"\x90")
    return mod.decode(lambda va, n: blob[va - VA:va - VA + n], VA)
def run(mod, code, dest=0, src=0, mem=None):
    row = decode(mod, code)
    emu = mod.Machine.__new__(mod.Machine)
    emu.regs = [0] * 16
    emu.regs[3] = 0x2000
    emu.xmm = [0] * 16
    emu.xmm[1] = dest
    emu.xmm[2] = src
    emu.xmm[9] = dest
    emu.cf = emu.zf = emu.sf = emu.of = emu.pf = emu.af = True
    if mem is not None:
        emu.memory = types.SimpleNamespace(
            bytes_at=lambda addr, n: mem.to_bytes(16, "little")[:n])
    emu.step(row)
    return emu, row
class MulpsTests(unittest.TestCase):
    def test_decode_forms_and_siblings_intact(self):
        for mod in MODULES:
            row = decode(mod, bytes.fromhex("0f59ca"))
            self.assertEqual((row.op, row.width, row.size), ("mulps", 16, 3))
            self.assertEqual((row.a, row.b), (("x", 1), ("x", 2)))
            row = decode(mod, bytes.fromhex("440f59ca"))
            self.assertEqual((row.op, row.size, row.a, row.b),
                             ("mulps", 4, ("x", 9), ("x", 2)))
            row = decode(mod, bytes.fromhex("0f590b"))
            self.assertEqual(row.op, "mulps")
            self.assertEqual(row.a, ("x", 1))
            self.assertEqual(row.b[0], "m")
            # Mandatory-prefix siblings keep their own meanings.
            self.assertEqual(decode(mod, bytes.fromhex("f30f59ca")).op, "mulss")
            self.assertEqual(decode(mod, bytes.fromhex("f20f59ca")).op, "mulsd")
        self.assertEqual(decode(bole, bytes.fromhex("660f59ca")).op, "mulpd")
    def test_mulps_multiplies_each_lane(self):
        dest = pack_lanes([1.5, -2.0, 0.0, 4.0])
        src = pack_lanes([2.0, 3.0, -5.0, 0.25])
        expected = pack_lanes([3.0, -6.0, -0.0, 1.0])
        for mod in MODULES:
            emu, _ = run(mod, bytes.fromhex("0f59ca"), dest=dest, src=src)
            self.assertEqual(emu.xmm[1], expected)
            self.assertEqual(emu.xmm[2], src)
            self.assertTrue(emu.cf and emu.zf and emu.sf and emu.of and emu.pf and emu.af)
            # Memory source form reads the full 128-bit operand.
            emu, _ = run(mod, bytes.fromhex("0f590b"), dest=dest, mem=src)
            self.assertEqual(emu.xmm[1], expected)
    def test_mulps_nan_and_overflow_lanes(self):
        # Lane 0: signaling NaN quiets in place; lane 1: overflow to
        # +inf; lane 2: inf * 0 gives the indefinite QNaN; lane 3:
        # negative overflow to -inf. Other lanes are unaffected.
        dest = pack_bits([0x7F800001, f32bits(3.0e38), 0x7F800000, f32bits(-3.0e38)])
        src = pack_lanes([2.0, 2.0, 0.0, 2.0])
        expected = pack_bits([0x7FC00001, 0x7F800000, 0xFFC00000, 0xFF800000])
        for mod in MODULES:
            emu, _ = run(mod, bytes.fromhex("0f59ca"), dest=dest, src=src)
            self.assertEqual(emu.xmm[1], expected)
if __name__ == "__main__":
    unittest.main()
