import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


RAX, RCX = 0, 1


class Crc32UndefinedFlagsTests(unittest.TestCase):
    def test_crc32_poisons_undefined_status_flags(self):
        # crc32 eax, cl: Intel leaves CF/OF/SF/ZF/AF/PF undefined, so a
        # following conditional must refuse the stale pre-instruction
        # flags instead of consuming them as if CRC32 preserved them.
        machine = x86_115.Machine(None)
        machine.regs[RAX] = 7
        machine.regs[RCX] = 9
        machine.cf = machine.zf = True
        machine.step(x86_115.decode(window([0xF2, 0x0F, 0x38, 0xF0, 0xC1]), 0))
        self.assertEqual(
            machine.unsupported_flags,
            {"cf", "of", "sf", "zf", "af", "pf"})
        with self.assertRaises(x86_115.Halt):
            machine.condition(4)  # je reads ZF

    def test_crc32_result_unchanged(self):
        machine = x86_115.Machine(None)
        machine.regs[RAX] = 0xFFFFFFFF
        for byte in b"123456789":
            machine.regs[RCX] = byte
            machine.step(x86_115.decode(
                window([0xF2, 0x0F, 0x38, 0xF0, 0xC1]), 0))
        self.assertEqual(machine.regs[RAX], 0x1CF96D7C)


if __name__ == "__main__":
    unittest.main()
