import importlib, importlib.util, os, sys, unittest
from pathlib import Path
def load(name):
    root = Path(__file__).resolve().parents[1]
    tools = root/'tools' if (root/'tools').is_dir() else root/'green'/'tools'
    sys.path.insert(0, str(tools))
    override = os.environ.get('MODULE_PATH')
    if override:
        spec = importlib.util.spec_from_file_location(name, override)
        mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
        spec.loader.exec_module(mod); return mod
    return importlib.import_module(name)

m = load('list_append_erase_54b50_115')
class T(unittest.TestCase):
    def test_erase_with_zero_size_does_not_wrap(self):
        holder = m.Holder(7)
        node = m.append(holder)
        slot = m.Slot(); m.install_handle(slot, node)
        holder.size = 0
        with self.assertRaises(ValueError):
            m.erase(holder, slot)
        self.assertEqual(holder.size, 0)
        self.assertEqual(holder.values(), [7])
    def test_ordinary_erase_still_unlinks(self):
        holder = m.Holder(7)
        node = m.append(holder)
        slot = m.Slot(); m.install_handle(slot, node)
        self.assertEqual(m.erase(holder, slot),
                         [("node", 0x18), ("cell", 8)])
        self.assertEqual((holder.size, holder.values()), (0, []))
if __name__ == '__main__': unittest.main()
