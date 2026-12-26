import pathlib, struct, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import prune_user_states_115
import quantities_price_map_115
MODULES = (prune_user_states_115, quantities_price_map_115)
def decode(module, hex_bytes):
    data = bytes.fromhex(hex_bytes) + b"\x00" * 8
    return module.decode(lambda va, count: data[:count], 0)
class FakeMemory:
    def __init__(self, value): self.value = value
    def bytes_at(self, address, count):
        assert address == 0x4000 and count == 16
        return self.value.to_bytes(16, "little")
def lanes(*values):
    return sum((v & 0xFFFFFFFF) << (32 * i) for i, v in enumerate(values))
def words(*values):
    return sum(v << (16 * i) for i, v in enumerate(values))
def run(module, hex_bytes, dst, src, memory_source=False):
    row = decode(module, hex_bytes)
    machine = module.Machine.__new__(module.Machine)
    machine.regs = [0] * 16; machine.regs[2] = 0x4000
    machine.xmm = [0] * 16; machine.xmm[1] = dst; machine.xmm[2] = src
    machine.memory = FakeMemory(src) if memory_source else None
    machine.cf = machine.zf = machine.sf = True
    machine.of = machine.pf = machine.af = False
    machine.step(row); return machine
class PackusdwTests(unittest.TestCase):
    def test_decode_and_reject_invalid_forms(self):
        for module in MODULES:
            for hex_bytes, size in (("660f382bca",5),("660f382b0a",5),("66440f382bca",6)):
                row = decode(module, hex_bytes)
                self.assertEqual((row.op, row.size), ("packusdw", size))
            self.assertEqual(decode(module, "66440f382bca").a, ("x", 9))
            for hex_bytes in ("0f382bca","f20f382bca","f30f382bca","66f20f382bca"):
                with self.assertRaises(module.EvidenceError):
                    decode(module, hex_bytes)
            self.assertEqual(decode(module, "660f6bca").op, "packssdw")
    def test_execute_saturate_and_memory_source(self):
        for module in MODULES:
            machine = run(module, "660f382bca",
                          lanes(42,-1,65535,70000),
                          lanes(65536,0,2147483647,-2147483648))
            self.assertEqual(machine.xmm[1],
                             words(42,0,65535,65535,65535,0,65535,0))
            self.assertTrue(machine.cf and machine.zf and machine.sf)
            self.assertFalse(machine.of or machine.pf or machine.af)
            machine = run(module, "660f382b0a",
                          lanes(-2147483648,1,65534,65537),
                          lanes(2,-2,100000,65535), memory_source=True)
            self.assertEqual(machine.xmm[1],
                             words(0,1,65534,65535,2,0,65535,65535))
if __name__ == "__main__":
    unittest.main()
