import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def step(m, raw):
    return m.step(x86_115.decode(window(raw), 0))


class MsrListTests(unittest.TestCase):
    def machine(self):
        m = x86_115.Machine(None)
        m.regs[x86_115.RSI] = x86_115.HEAP_BASE          # MSR address table
        m.regs[x86_115.RDI] = x86_115.HEAP_BASE + 0x100  # data table
        for index, addr in enumerate((0x10, 0x1B, 0xC0000080)):
            m.memory.put_bytes(x86_115.HEAP_BASE + 8 * index,
                               addr.to_bytes(8, "little"))
        return m

    def test_wrmsrlist_then_rdmsrlist(self):
        m = self.machine()
        for index, value in enumerate((0x1111, 0x2222, 0x3333)):
            m.memory.put_bytes(x86_115.HEAP_BASE + 0x100 + 8 * index,
                               value.to_bytes(8, "little"))
        m.regs[x86_115.RCX] = 0b101  # entries 0 and 2 valid, 1 skipped
        m.cf = True
        step(m, [0xF3, 0x0F, 0x01, 0xC6])  # wrmsrlist
        self.assertEqual(m.msrs, {0x10: 0x1111, 0xC0000080: 0x3333})
        self.assertTrue(m.cf)  # flags untouched
        for index in range(3):
            m.memory.put_bytes(x86_115.HEAP_BASE + 0x100 + 8 * index,
                               bytes(8))
        step(m, [0xF2, 0x0F, 0x01, 0xC6])  # rdmsrlist
        got = [m.memory.read(x86_115.HEAP_BASE + 0x100 + 8 * i, 8)
               for i in range(3)]
        self.assertEqual(got, [0x1111, 0, 0x3333])

    def test_decode_and_empty_bitmap(self):
        for raw, name in (([0xF2, 0x0F, 0x01, 0xC6], "rdmsrlist"),
                          ([0xF3, 0x0F, 0x01, 0xC6], "wrmsrlist")):
            row = x86_115.decode(window(raw), 0)
            self.assertEqual((row.op, row.size), (name, 4))
        m = self.machine()
        m.regs[x86_115.RCX] = 0
        step(m, [0xF2, 0x0F, 0x01, 0xC6])
        self.assertEqual(m.memory.read(x86_115.HEAP_BASE + 0x100, 8),
                         0)  # untouched heap


if __name__ == "__main__":
    unittest.main()
