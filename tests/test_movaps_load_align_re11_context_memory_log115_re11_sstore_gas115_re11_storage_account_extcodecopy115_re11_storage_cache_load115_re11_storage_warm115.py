import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import re11_context_memory_log115
import re11_sstore_gas115
import re11_storage_account_extcodecopy115
import re11_storage_cache_load115
import re11_storage_warm115
MODULES = [re11_context_memory_log115, re11_sstore_gas115, re11_storage_account_extcodecopy115, re11_storage_cache_load115, re11_storage_warm115]

class FakeImage:
    relative = {}
    def __init__(self, code): self._code = code
    def code(self, va, size): return (self._code + bytes(16))[:size]
    def section_of(self, va): return (None, None)
    def read(self, va, size): return bytes(size)

def machine(mod, code, at):
    m = mod.Machine(FakeImage(code))
    m.add_region(0x10000, 0x1000, bytes(range(256)) * 4)
    m.regs[0] = at
    return m

class MovapsLoadAlignmentTests(unittest.TestCase):
    """MOVAPS/MOVAPD xmm, m128 fault (#GP) on a non-16-byte-aligned
    source (Intel SDM Vol. 2); the store form already faults in these
    copies, but the load form silently loaded unaligned. MOVUPS
    (0f 10) stays unaligned-tolerant."""
    def test_unaligned_movaps_load_faults(self):
        for mod in MODULES:
            for code in (bytes([0x0f, 0x28, 0x00]), bytes([0x66, 0x0f, 0x28, 0x00])):
                m = machine(mod, code, 0x10001)
                with self.assertRaises(Exception):
                    m.step(0x400000)
    def test_aligned_movaps_and_unaligned_movups_load(self):
        for mod in MODULES:
            m = machine(mod, bytes([0x0f, 0x28, 0x00]), 0x10000)
            m.step(0x400000)
            self.assertEqual(m.xmm[0], int.from_bytes(bytes(range(16)), "little"))
            m = machine(mod, bytes([0x0f, 0x10, 0x00]), 0x10001)
            m.step(0x400000)
            self.assertEqual(m.xmm[0], int.from_bytes(bytes(range(1, 17)), "little"))

if __name__ == "__main__":
    unittest.main()
