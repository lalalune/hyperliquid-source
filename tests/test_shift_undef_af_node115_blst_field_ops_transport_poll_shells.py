import pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
import node115_blst_field_ops as blst
import transport_poll_shells_115 as tps

class ShiftUndefAf(unittest.TestCase):
    def test_blst(self):
        m = blst.Cpu(None, None)
        self.assertIs(m.af, False)
        m.alu('add', 0x0F, 0x01, 64); self.assertIs(m.af, True)
        def shift(name, n):
            m.fetch = lambda va: blst.Decoded(va, 4, name, 'shift', (name, ('r', 0), n, 64))
            m.regs[0] = 0x1234; m.rip = 0x1000; m.step()
        shift('shl', 1); self.assertIsNone(m.af)
        m.alu('sub', 0x10, 0x01, 64); self.assertIs(m.af, True)
        shift('shr', 2); self.assertIsNone(m.af)
        m.cf = 1; m.alu('adc', 0x0F, 0x00, 64); self.assertIs(m.af, True)
        shift('sar', 1); self.assertIsNone(m.af)
        m.cf = 1; m.alu('sbb', 0x10, 0x0F, 64); self.assertIs(m.af, True)
        shift('shl', 0); self.assertIs(m.af, True)  # zero count keeps flags

    def test_tps(self):
        m = tps.Machine(None, {}, {})
        self.assertIs(m.af, False)
        seq = [
            tps.Insn(0x1000, b'\x00'*4, 'add', 8, ('r', 0), ('i', 1)),
            tps.Insn(0x1004, b'\x00'*4, 'shift', 8, ('r', 0), ('i', 1), 'shl'),
            tps.Insn(0x1008, b'\x00'*4, 'sub', 8, ('r', 0), ('i', 1)),
            tps.Insn(0x100c, b'\x00'*4, 'shift', 8, ('r', 0), ('i', 2), 'shr'),
            tps.Insn(0x1010, b'\x00'*4, 'shift', 8, ('r', 0), ('i', 0), 'shl'),
            tps.Insn(0x1014, b'\x00'*1, 'ret', 8),
        ]
        by_va = {i.va: i for i in seq}
        m.fetch = lambda va: by_va[va]
        m.reg[0] = 0x0F
        m.reg[4] = tps.STACK_TOP - 8
        for i, b in enumerate(tps.SENTINEL.to_bytes(8, 'little')):
            m.mem[m.reg[4] + i] = b
        # run one instruction at a time via ret-terminated slices is complex;
        # instead step through run() and check final state after zero-count shift
        m.run(0x1000)
        # add 0x0F+1 defines AF, shl poisons, sub 0x20-1 defines AF, shr poisons,
        # zero-count shl preserves the poisoned (undefined) AF
        self.assertIsNone(m.af)
        # and a fresh add redefines AF after the poison
        m2 = tps.Machine(None, {}, {})
        seq2 = [tps.Insn(0x2000, b'\x00'*4, 'add', 8, ('r', 0), ('i', 1)),
                tps.Insn(0x2004, b'\x00'*1, 'ret', 8)]
        by2 = {i.va: i for i in seq2}
        m2.fetch = lambda va: by2[va]
        m2.reg[0] = 0x0F
        m2.reg[4] = tps.STACK_TOP - 8
        for i, b in enumerate(tps.SENTINEL.to_bytes(8, 'little')):
            m2.mem[m2.reg[4] + i] = b
        m2.run(0x2000)
        self.assertIs(m2.af, True)

if __name__ == "__main__":
    unittest.main()
