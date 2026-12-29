import importlib.util, os, pathlib, unittest
import sys, types
TOOL = "test_abci_state_save_generic_115_vex_jcc"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_stub = types.ModuleType("abci_state_save_generic_115")
_stub.cpu = types.SimpleNamespace(decode=lambda data, offset, va: offset)
def _jcc_sites(image, base):
    return [(base + 5, 6)] if image.data[5:7] == bytes.fromhex("0f84") else []
_stub.jcc_sites = _jcc_sites
sys.modules["abci_state_save_generic_115"] = _stub
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_rebound_base_moves_jcc_sites(self):
        orig = m.BASE; m.BASE = 0x9000
        try:
            self.assertEqual(m.VexIsNotJcc().sites("c4e2758c00" + "0f8400000000" + "c3"), [(0x1005, 6)])
        finally:
            m.BASE = orig
    def test_well_formed_control(self):
        self.assertEqual(m.VexIsNotJcc().sites("c4e2758c00" + "0f8400000000" + "c3"), [(0x1005, 6)])
        self.assertEqual(m.VexIsNotJcc().sites("c4e2758c00" + "c4e2758e00" + "c3"), [])
if __name__ == "__main__":
    unittest.main()
