import importlib.util, os, pathlib, unittest
TOOL = "list_append_erase_54b50_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
import sys, types
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_defect(self):
        h = m.Holder("v"); node = m.append(h); slot = m.Slot()
        m.install_handle(slot, node); node.freed = True
        with self.assertRaises(ValueError):
            m.erase(h, slot)
        self.assertEqual(h.size, 1)
    def test_control(self):
        h = m.Holder("v"); node = m.append(h); slot = m.Slot()
        m.install_handle(slot, node)
        self.assertEqual(m.erase(h, slot), [("node", 0x18), ("cell", 8)])
        self.assertEqual(h.size, 0)

if __name__ == "__main__":
    unittest.main()
