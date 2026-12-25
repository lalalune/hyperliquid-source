"""0x66 operand-size prefix forms: imm16 candidates and disp32 word stores (#115)."""
import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import evm_bn254_precompiles_115 as bn  # noqa: E402
import freeze_snapshot_115 as freeze  # noqa: E402


class ByteCandidatesOp16(unittest.TestCase):
    def candidates(self, rows):
        decoded = {0x1000: [(0x1000 + off, f) for off, f in rows]}
        return bn.byte_candidates(decoded)

    def test_mov_r16_imm16(self):
        # 66 b8 34 12 = mov ax, 0x1234 (4 bytes); low imm byte at +2.
        out = self.candidates([(0, {"op": 0xB8, "bytes": bytes.fromhex("66b83412"),
                                     "imm": 0x1234, "rex": 0})])
        self.assertEqual(out[0][0], 0x1002)
        self.assertEqual(out[0][1], 0x34 ^ 1)

    def test_group1_and_mov_mem_imm16(self):
        # 66 81 c0 34 12 = add ax, 0x1234; 66 c7 c0 34 12 = mov ax, 0x1234
        # via group 11; both 5 bytes with the imm16 low byte at +3.
        for op, raw in ((0x81, "6681c03412"), (0xC7, "66c7c03412")):
            out = self.candidates([(0, {"op": op, "bytes": bytes.fromhex(raw),
                                         "imm": 0x1234, "rex": 0})])
            self.assertEqual(out[0][0], 0x1003, raw)
            self.assertEqual(out[0][1], 0x34 ^ 1, raw)

    def test_cmp_ax_imm16(self):
        # 66 3d 34 12 = cmp ax, 0x1234 (4 bytes), imm16 low byte at +2.
        out = self.candidates([(0, {"op": 0x3D, "bytes": bytes.fromhex("663d3412"),
                                     "imm": 0x1234, "rex": 0})])
        self.assertEqual(out[0][0], 0x1002)
        self.assertEqual(out[0][1], 0x34 ^ 1)

    def test_imm32_and_imm64_controls(self):
        out = self.candidates([
            (0, {"op": 0xB8, "bytes": bytes.fromhex("b878563412"),
                 "imm": 0x12345678, "rex": 0}),
            (16, {"op": 0xB8, "bytes": bytes.fromhex("48b87856341200000000"),
                  "imm": 0x12345678, "rex": 0x48}),
            (32, {"op": 0x81, "bytes": bytes.fromhex("81c078563412"),
                  "imm": 0x12345678, "rex": 0}),
        ])
        self.assertEqual([c[0] for c in out], [0x1001, 0x1012, 0x1022])
        self.assertEqual([c[1] for c in out], [0x78 ^ 1] * 3)


class Disp32StoresOp16(unittest.TestCase):
    def stores(self, code, disp=0x1C58):
        orig = freeze.sections
        freeze.sections = lambda data: [
            {"name": ".text", "type": 1, "address": 0x1000,
             "offset": 0, "size": len(data)}]
        try:
            return freeze.disp32_stores(code, disp)
        finally:
            freeze.sections = orig

    def test_word_stores_with_disp32(self):
        disp = struct.pack("<I", 0x1C58)
        seqs = [
            bytes.fromhex("668980") + disp,        # mov [rax+disp], ax
            bytes.fromhex("66488980") + disp,      # 66+REX.W mov [rax+disp], rax
            bytes.fromhex("488980") + disp,        # mov [rax+disp], rax
            bytes.fromhex("8980") + disp,          # mov [rax+disp], eax
            bytes.fromhex("66c780") + disp + bytes.fromhex("3412"),
        ]
        code = b"".join(seqs)
        want, off = [], 0x1000
        for seq in seqs:
            want.append(off)
            off += len(seq)
        self.assertEqual(self.stores(code), want)


if __name__ == "__main__":
    unittest.main()
