import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import book_peer_links_115  # noqa: E402
import book_slab_link_115  # noqa: E402

MODULES = (book_slab_link_115, book_peer_links_115)
RAX, RBX = 0, 3
BASE = 0x8000


def decode(module, hex_bytes):
    data = bytes.fromhex(hex_bytes) + b"\x00" * 8
    return module.decode(lambda va, count: data[:count], 0)


class FakeMemory:
    def __init__(self):
        self.data = bytearray(0x1000)

    def read(self, addr, count):
        at = addr & 0xFFF
        return int.from_bytes(self.data[at:at + count], "little")

    def write(self, addr, count, value):
        at = addr & 0xFFF
        self.data[at:at + count] = (value & ((1 << (8 * count)) - 1)).to_bytes(
            count, "little")


def run(module, hex_bytes, rax=0, rbx=BASE, seed=b"", cf=False, of=False):
    machine = module.Machine.__new__(module.Machine)
    machine.regs = [0] * 16
    machine.regs[RAX], machine.regs[RBX] = rax, rbx
    machine.xmm = [0] * 16
    machine.memory = FakeMemory()
    machine.memory.data[0:len(seed)] = seed
    machine.cf, machine.of = cf, of
    machine.zf = machine.sf = machine.pf = machine.af = True
    machine.step(decode(module, hex_bytes))
    return machine


class AdcxAdoxTests(unittest.TestCase):
    def test_decode(self):
        for module in MODULES:
            row = decode(module, "660f38f6c3")
            self.assertEqual((row.op, row.size, row.width, row.a, row.b),
                             ("adcx", 5, 4, ("r", RAX), ("r", RBX)))
            row = decode(module, "f30f38f603")
            self.assertEqual((row.op, row.size, row.width, row.a, row.b[0]),
                             ("adox", 5, 4, ("r", RAX), "m"))
            self.assertEqual(decode(module, "66480f38f6c3").width, 8)
            self.assertEqual(decode(module, "f3480f38f6c3").width, 8)
            # No mandatory prefix, or F2, is not ADCX/ADOX.
            for bad in ("0f38f6c3", "f20f38f6c3"):
                with self.assertRaises(module.EvidenceError):
                    decode(module, bad)
            # Siblings still decode.
            self.assertEqual(decode(module, "11c3").op, "adc")
            self.assertEqual(decode(module, "f20f38f103").op, "crc32")

    def test_adcx_uses_cf_preserves_of_and_status(self):
        for module in MODULES:
            machine = run(module, "660f38f6c3", rax=0xFFFFFFFF, rbx=0,
                          cf=True, of=True)
            self.assertEqual(machine.regs[RAX], 0)
            self.assertTrue(machine.cf)   # carry out
            self.assertTrue(machine.of)   # other chain preserved
            self.assertTrue(machine.zf and machine.sf
                            and machine.pf and machine.af)
            machine = run(module, "660f38f6c3", rax=5, rbx=7,
                          cf=False, of=True)
            self.assertEqual(machine.regs[RAX], 12)
            self.assertFalse(machine.cf)
            self.assertTrue(machine.of)

    def test_adox_uses_of_preserves_cf_and_memory_source(self):
        for module in MODULES:
            machine = run(module, "f30f38f603", rax=0xFFFFFFFF,
                          seed=(0).to_bytes(4, "little"),
                          cf=True, of=True)
            self.assertEqual(machine.regs[RAX], 0)
            self.assertTrue(machine.of)   # carry out on OF chain
            self.assertTrue(machine.cf)   # CF chain preserved
            self.assertTrue(machine.zf and machine.sf
                            and machine.pf and machine.af)
            machine = run(module, "f3480f38f6c3",
                          rax=0xFFFFFFFFFFFFFFFF, rbx=1,
                          cf=True, of=False)
            self.assertEqual(machine.regs[RAX], 0)
            self.assertTrue(machine.of)
            self.assertTrue(machine.cf)


if __name__ == "__main__":
    unittest.main()
