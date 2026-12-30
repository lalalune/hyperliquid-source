import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def step(m, raw):
    return m.step(x86_115.decode(window(raw), 0))


class MovrsTests(unittest.TestCase):
    def machine(self):
        m = x86_115.Machine(None)
        m.regs[x86_115.RBX] = x86_115.HEAP_BASE
        m.memory.put_bytes(x86_115.HEAP_BASE,
                           (0x1122334455667788).to_bytes(8, "little"))
        return m

    def test_decode_and_step_widths(self):
        # movrs eax, [rbx] (0F 38 8B /r); 32-bit load zero-extends.
        m = self.machine()
        m.regs[x86_115.RAX] = (1 << 64) - 1
        row = x86_115.decode(window([0x0F, 0x38, 0x8B, 0x03]), 0)
        self.assertEqual((row.op, row.size, row.width), ("movrs", 4, 4))
        m.step(row)
        self.assertEqual(m.regs[x86_115.RAX], 0x55667788)
        # movrs rax, [rbx] with REX.W; 66 selects the 16-bit form.
        m = self.machine()
        step(m, [0x48, 0x0F, 0x38, 0x8B, 0x03])
        self.assertEqual(m.regs[x86_115.RAX], 0x1122334455667788)
        m = self.machine()
        m.regs[x86_115.RAX] = (1 << 64) - 1
        step(m, [0x66, 0x0F, 0x38, 0x8B, 0x03])  # movrs ax, [rbx]
        self.assertEqual(m.regs[x86_115.RAX],
                         ((1 << 64) - 1) & ~0xFFFF | 0x7788)

    def test_byte_form_and_high_byte(self):
        # movrs al, [rbx] (0F 38 8A /r) and movrs ah, [rbx] (no REX).
        m = self.machine()
        m.regs[x86_115.RAX] = (1 << 64) - 1
        row = x86_115.decode(window([0x0F, 0x38, 0x8A, 0x03]), 0)
        self.assertEqual((row.op, row.size, row.width), ("movrs", 4, 1))
        m.step(row)
        self.assertEqual(m.regs[x86_115.RAX] & 0xFF, 0x88)
        m = self.machine()
        m.regs[x86_115.RAX] = 0
        step(m, [0x0F, 0x38, 0x8A, 0x23])  # movrs ah, [rbx]
        self.assertEqual(m.regs[x86_115.RAX], 0x8800)
        # REX.R extends the destination: movrs r8d, [rbx].
        m = self.machine()
        step(m, [0x44, 0x0F, 0x38, 0x8B, 0x03])
        self.assertEqual(m.regs[8], 0x55667788)

    def test_register_source_and_prefixes_rejected(self):
        for raw in ([0x0F, 0x38, 0x8B, 0xC3],   # register source: #UD
                    [0x0F, 0x38, 0x8A, 0xC3],
                    [0xF2, 0x0F, 0x38, 0x8B, 0x03],
                    [0xF3, 0x0F, 0x38, 0x8A, 0x03]):
            with self.assertRaises(x86_115.EvidenceError):
                x86_115.decode(window(raw), 0)
        # Sibling MOVBE load is unchanged.
        m = self.machine()
        step(m, [0x0F, 0x38, 0xF0, 0x03])  # movbe eax, [rbx]
        self.assertEqual(m.regs[x86_115.RAX], 0x88776655)


if __name__ == "__main__":
    unittest.main()
