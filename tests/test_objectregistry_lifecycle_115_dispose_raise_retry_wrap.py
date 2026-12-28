import importlib.util, os, pathlib, unittest
TOOL = "objectregistry_lifecycle_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class Owner:
    def dispose(self): raise RuntimeError("boom")
class T(unittest.TestCase):
    def test_defect_dispose_raise_retry_wraps(self):
        cb = m.ControlBlock(1, use=1, weak=2)
        sp = m.SharedPtr(Owner(), cb)
        with self.assertRaises(RuntimeError):
            sp.release()
        self.assertEqual((cb.use, cb.weak), (0, 1))
        self.assertFalse(sp.release())
        self.assertEqual((cb.use, cb.weak), (0, 1))
    def test_control(self):
        class Ok:
            def __init__(self): self.disposed = False
            def dispose(self): self.disposed = True
        owner = Ok(); cb = m.ControlBlock(1, use=1, weak=1)
        sp = m.SharedPtr(owner, cb)
        self.assertTrue(sp.release())
        self.assertTrue(owner.disposed and cb.destroyed)
        self.assertFalse(sp.release())
if __name__ == "__main__": unittest.main()
