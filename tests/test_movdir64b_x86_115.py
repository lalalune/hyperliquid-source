import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def dec(raw):
    data = bytes(raw) + bytes(16)
    return x86_115.decode(lambda va, count: data[va:va + count], 0)


class Movdir64bTests(unittest.TestCase):
    def test_copies_64_bytes_to_register_address(self):
        m = x86_115.Machine(None)
        src = x86_115.HEAP_BASE
        dst = x86_115.HEAP_BASE + 0x1000
        payload = bytes(range(64))
        m.memory.put_bytes(src, payload)
        m.memory.put_bytes(dst - 1, b"\xAA" + bytes(64) + b"\xBB")
        m.regs[x86_115.RAX] = src
        m.regs[x86_115.RBX] = dst
        m.step(dec([0x66, 0x0F, 0x38, 0xF8, 0x18]))  # movdir64b rbx, [rax]
        self.assertEqual(m.memory.bytes_at(dst, 64), payload)
        self.assertEqual(m.memory.bytes_at(dst - 1, 1), b"\xAA")
        self.assertEqual(m.memory.bytes_at(dst + 64, 1), b"\xBB")

    def test_register_source_and_wrong_prefix_refused(self):
        for raw in ([0x66, 0x0F, 0x38, 0xF8, 0xD8],   # register source
                    [0x0F, 0x38, 0xF8, 0x18],          # no 66
                    [0xF2, 0x0F, 0x38, 0xF8, 0x18],    # enqcmd, not movdir64b
                    [0xF3, 0x0F, 0x38, 0xF8, 0x18]):   # enqcmds
            with self.assertRaises(x86_115.EvidenceError):
                dec(raw)


if __name__ == "__main__":
    unittest.main()
