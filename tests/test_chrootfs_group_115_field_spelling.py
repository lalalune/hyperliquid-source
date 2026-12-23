import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import chrootfs_group_115 as m
class _Key(str): pass
def _respell(obj, field, value):
    obj.__dict__[_Key(field)] = obj.__dict__.pop(field)
    if value is not None:
        obj.__dict__[_Key(field)] = value
    return obj
class FieldSpelling(unittest.TestCase):
    def test_deleted_or_respelled_fields_refuse(self):
        g = m.OptionGroup("chroot_dir", 0x30, m.CHROOT_MAP, 1)
        del g.name
        with self.assertRaises(ValueError): g.heap_backed
        g = _respell(m.OptionGroup("x", 0x30, m.CHROOT_MAP, 1),
                     "name", "a-very-long-name-over-sso")
        with self.assertRaises(ValueError): g.heap_backed
        vec = _respell(m.build_chrootfs(), "groups", None)
        with self.assertRaises(ValueError): vec.size
        vec = m.build_chrootfs(); del vec.groups
        with self.assertRaises(ValueError): vec.size
        vec = _respell(m.build_chrootfs(), "capacity", 99)
        with self.assertRaises(ValueError):
            vec.register("x", 0x30, m.CHROOT_MAP, 1)
        entry = _respell(m.chroot_dir_entry(), "pack", None)
        with self.assertRaises(ValueError): entry.option_type
    def test_well_formed_preserved(self):
        vec = m.build_chrootfs()
        self.assertEqual((vec.size, vec.capacity), (2, 2))
        self.assertFalse(vec.groups[1].heap_backed)
        self.assertEqual(m.chroot_dir_entry().option_type, 9)
        self.assertEqual(m.chroot_dir_entry().verification, 0)
if __name__ == "__main__": unittest.main()
