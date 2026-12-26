import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import book_peer_clear_115 as clear  # noqa: E402
import book_peer_links_115 as links  # noqa: E402

VA = 0x1000
FULL = (1 << 64) - 1


def run(mod, code, rax=FULL, mem=b""):
    row = mod.decode(lambda va, n: code.ljust(16, b"\x90")[:n], VA)
    machine = mod.Machine.__new__(mod.Machine)
    machine.memory = mod.Memory(None)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.regs[0] = rax
    machine.regs[1] = mod.HEAP_BASE
    machine.cf = machine.zf = machine.sf = machine.of = machine.pf = True
    if mem:
        machine.memory.put_bytes(mod.HEAP_BASE, mem)
    machine.step(row)
    return machine, row


class MovbeTests(unittest.TestCase):
    def test_load32_byte_swaps_and_clears_upper(self):
        # 0F 38 F0 01 = movbe (%rcx), %eax
        for mod in (clear, links):
            with self.subTest(mod=mod.__name__):
                m, row = run(mod, bytes.fromhex("0f38f001"),
                             mem=bytes.fromhex("01020304"))
                self.assertEqual(m.regs[0], 0x01020304)
                self.assertEqual(row.size, 4)
                self.assertTrue(m.cf and m.zf)

    def test_load64_byte_swaps(self):
        # 48 0F 38 F0 01 = movbe (%rcx), %rax
        for mod in (clear, links):
            with self.subTest(mod=mod.__name__):
                m, _ = run(mod, bytes.fromhex("480f38f001"),
                           mem=bytes.fromhex("0102030405060708"))
                self.assertEqual(m.regs[0], 0x0102030405060708)

    def test_store32_and_store16_byte_swap(self):
        # 0F 38 F1 01 = movbe %eax, (%rcx); 66 0F 38 F1 01 = %ax form
        for mod in (clear, links):
            with self.subTest(mod=mod.__name__):
                m, _ = run(mod, bytes.fromhex("0f38f101"), rax=0x01020304)
                self.assertEqual(
                    m.memory.bytes_at(mod.HEAP_BASE, 4),
                    bytes.fromhex("01020304"))
                m, _ = run(mod, bytes.fromhex("660f38f101"), rax=0xAABB)
                self.assertEqual(
                    m.memory.bytes_at(mod.HEAP_BASE, 2),
                    bytes.fromhex("aabb"))

    def test_crc32_sibling_still_works_and_register_form_rejected(self):
        # F2 0F 38 F0 01 = crc32b (%rcx), %eax (pre-existing sibling);
        # 0F 38 F0 C1 has mod=3, which is #UD for MOVBE.
        for mod in (clear, links):
            with self.subTest(mod=mod.__name__):
                m, row = run(mod, bytes.fromhex("f20f38f001"), rax=0,
                             mem=b"\x01")
                self.assertEqual(row.op, "crc32")
                self.assertNotEqual(m.regs[0], 0)
                with self.assertRaises(mod.EvidenceError):
                    mod.decode(
                        lambda va, n: bytes.fromhex("0f38f0c1").ljust(16, b"\x90")[:n],
                        VA)


if __name__ == "__main__":
    unittest.main()
