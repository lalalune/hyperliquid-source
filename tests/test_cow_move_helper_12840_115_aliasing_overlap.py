import importlib.util, os, pathlib, unittest
TOOL = "cow_move_helper_12840_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class Alloc:
    def alloc(self, size): raise AssertionError("no alloc expected")
    def free(self, addr, size): raise AssertionError("no free expected")
class T(unittest.TestCase):
    def test_defect_overlapping_source_refused_untouched(self):
        mem = bytearray(0x200)
        for i in range(len(mem)): mem[i] = 0xAA
        before = bytes(mem)
        with self.assertRaises(ValueError):
            m.cow_move_helper(mem, 0, 0x1234, 0x10, Alloc())
        self.assertEqual(bytes(mem), before)
    def test_control(self):
        mem = bytearray(0x200)
        old = 0x80
        mem[old:old+8] = old.to_bytes(8, "little")
        mem[old+0x18:old+0x20] = (old+0x18).to_bytes(8, "little")
        m.cow_move_helper(mem, 0, 0x1234, old, Alloc())
        self.assertEqual(int.from_bytes(mem[0x48:0x50], "little"), 0x1234)
        self.assertEqual(int.from_bytes(mem[0x10:0x18], "little"), 0)
if __name__ == "__main__": unittest.main()
