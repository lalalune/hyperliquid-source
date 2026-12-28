import importlib.util
import pathlib
import sys
import unittest


def _load():
    tools = pathlib.Path(__file__).resolve().parents[1] / "tools"
    if str(tools) not in sys.path:
        sys.path.insert(0, str(tools))
    spec = importlib.util.spec_from_file_location(
        "registry_factory_dispatch_115", tools / "registry_factory_dispatch_115.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _Obj:
    def __init__(self, name):
        self.name = name
        self.destroyed = False

    def destroy(self):
        self.destroyed = True


class RawMismatchTest(unittest.TestCase):
    def _registry(self, m, invoker):
        lib = m.ObjectLibrary("test")
        lib.entries[m.TYPE_BLOCK_CIPHER] = [
            m.FactoryEntry("Cipher", [], invoker, 0x1000)]
        reg = m.ObjectRegistry()
        reg.add_library(lib)
        return reg

    def test_returned_object_differs_from_stored_refuses(self):
        m = _load()
        stored, returned = _Obj("stored"), _Obj("returned")

        def creator(record, name, raw_slot, message_slot):
            raw_slot[0] = stored
            return returned

        slot = m.SharedSlot()
        with self.assertRaises(ValueError):
            m.dispatch(self._registry(m, 0x2000), "Cipher", slot,
                       {0x2000: creator})
        self.assertTrue(stored.destroyed)
        self.assertTrue(returned.destroyed)
        self.assertIsNone(slot.object)

    def test_stored_object_returned_control(self):
        m = _load()
        made = _Obj("made")

        def creator(record, name, raw_slot, message_slot):
            raw_slot[0] = made
            return made

        slot = m.SharedSlot()
        status, slot = m.dispatch(
            self._registry(m, 0x2000), "Cipher", slot,
            {0x2000: creator})
        self.assertEqual(status.code, m.K_OK)
        self.assertIs(slot.object, made)
        self.assertFalse(made.destroyed)


if __name__ == "__main__":
    unittest.main()
