import importlib.util, os, pathlib, unittest
TOOL = "guard_exchange_c700_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)
class T(unittest.TestCase):
    def test_rebound_gated_object_redirects_exchange(self):
        # Rebinding the public gated_object callee must not redirect
        # exchange onto a caller-supplied fake object, bypassing the
        # real object's closed flag.
        real = {"flag": 0, "field30": 7}
        fake = {"flag": 1, "field30": 99}
        state = {"gate": 1, "object": real}
        original = m.gated_object
        try:
            m.gated_object = lambda _state: fake
            self.assertEqual(m.exchange(state, 5), 0)
        finally:
            m.gated_object = original
        self.assertEqual(real["field30"], 7)
        self.assertEqual(fake["field30"], 99)
    def test_well_formed_control(self):
        obj = {"flag": 1, "field30": 7}
        state = {"gate": 1, "object": obj}
        slot = {"value": 0}
        m.acquire(state, slot, 9)
        self.assertEqual(slot["value"], 7)
        self.assertEqual(obj["field30"], 9)
        self.assertEqual(m.release(state, slot), 9)
        self.assertEqual(obj["field30"], 7)
