import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import owner_tail_phases_115 as mod
class Run683(unittest.TestCase):
    def test_malformed_old_refuses_before_install(self):
        mem = mod.Memory()
        owner = mem.alloc(0xD20)
        table = mem.alloc(0x100)
        with self.assertRaises(ValueError):
            mod.install_table(mem, owner, table, 0, {0: 0xDEAD})
        self.assertEqual(mem.read_qword(table), 0)
        self.assertEqual(mem.read_qword(table + 8), 0)
        with self.assertRaises(ValueError):
            mod.install_table(mem, owner, table, 0, {0: True})
        self.assertEqual(mem.read_qword(table + 8), 0)
    def test_well_formed_control(self):
        mem = mod.Memory()
        owner = mem.alloc(0xD20)
        table = mem.alloc(0x100)
        big, smalls, releases = mod.install_table(
            mem, owner, table, 0, {0: None})
        self.assertEqual(releases, [None])
        self.assertEqual(mem.read_qword(table + 8), smalls[0].addr)
if __name__ == "__main__":
    unittest.main()
