import pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
import book_peer_links_115 as book
import transport_peer_count_115 as tpc

class ShiftUndefAf(unittest.TestCase):
    def test_book_peer_links(self):
        m = book.Machine(None)
        self.assertIs(m.af, False)
        def shift(op, count):
            m.regs[0] = 0x1234; m.regs[3] = 0x5678
            if op in ("shld", "shrd"):
                row = book.Insn(0x1000, 5, op, ("r", 0), ("r", 3), width=8, target=count)
            else:
                row = book.Insn(0x1000, 4, op, ("r", 0), ("i", count), width=8)
            m.step(row)
        m.add_sub(0x0F, 0x01, 0, 8, False); self.assertIs(m.af, True)
        shift("shl", 1); self.assertIsNone(m.af)
        m.add_sub(0x10, 0x01, 0, 8, True); self.assertIs(m.af, True)
        shift("shr", 2); self.assertIsNone(m.af)
        m.add_sub(0x0F, 0x00, 1, 8, False); self.assertIs(m.af, True)   # adc carry-in
        shift("sar", 1); self.assertIsNone(m.af)
        m.add_sub(0x10, 0x0F, 1, 8, True); self.assertIs(m.af, True)    # sbb borrow-in
        shift("shld", 2); self.assertIsNone(m.af)
        m.add_sub(0x0F, 0x01, 0, 8, False); self.assertIs(m.af, True)
        shift("shrd", 2); self.assertIsNone(m.af)
        m.add_sub(0x0F, 0x01, 0, 8, False); self.assertIs(m.af, True)
        shift("shl", 0); self.assertIs(m.af, True)   # zero count keeps AF
        shift("shld", 0); self.assertIs(m.af, True)
        for op in ("and", "or", "xor", "test"):
            m.add_sub(0x0F, 0x01, 0, 8, False); self.assertIs(m.af, True)
            m.regs[0] = 0xFF; m.step(book.Insn(0x1000, 4, op, ("r", 0), ("i", 0x0F), width=8))
            self.assertIsNone(m.af)   # logic ops poison AF

    def test_transport_peer_count(self):
        m = tpc.Machine(None, None); m.fresh()
        self.assertIs(m.af, False)
        def shift(name, count):
            m.regs[0] = 0x1234
            m.step(tpc.Insn(0x1000, 4, "shift", ("r", 0), ("i", count), width=8, cc=name))
        m.alu("add", 0x0F, 0x01, 8); self.assertIs(m.af, True)
        shift("shl", 1); self.assertIsNone(m.af)
        m.alu("sub", 0x10, 0x01, 8); self.assertIs(m.af, True)
        shift("shr", 2); self.assertIsNone(m.af)
        m.f["c"] = 1; m.alu("adc", 0x0F, 0x00, 8); self.assertIs(m.af, True)
        shift("sar", 1); self.assertIsNone(m.af)
        m.f["c"] = 1; m.alu("sbb", 0x10, 0x0F, 8); self.assertIs(m.af, True)
        shift("rol", 1); self.assertIsNone(m.af)
        m.alu("add", 0x0F, 0x01, 8); self.assertIs(m.af, True)
        shift("ror", 1); self.assertIsNone(m.af)
        m.alu("cmp", 0x10, 0x01, 8); self.assertIs(m.af, True)
        shift("shl", 0); self.assertIs(m.af, True)   # zero count keeps AF
        for op in ("and", "or", "xor", "test"):
            m.alu("add", 0x0F, 0x01, 8); self.assertIs(m.af, True)
            m.alu(op, 0xFF, 0x0F, 8); self.assertIsNone(m.af)   # logic ops poison AF

if __name__ == "__main__":
    unittest.main()
