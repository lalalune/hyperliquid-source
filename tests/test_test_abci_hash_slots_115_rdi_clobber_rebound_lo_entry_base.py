import importlib.util, os, pathlib, unittest
import sys, types
TOOL = "test_abci_hash_slots_115_rdi_clobber"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_stub = types.ModuleType("abci_hash_slots_115")
_stub.ENTRY_TABLE = (0, 0); _stub.SLOTS = 0; _stub.read_va = lambda data, va, size: b""
def _entry_table(data):
    lo = _stub.ENTRY_TABLE[0]
    return [(None, lo + 7 + 0x100), (16, lo + 7 + 0x100)]
_stub.entry_table = _entry_table
sys.modules["abci_hash_slots_115"] = _stub
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def _code(self):
        return m.RAX_VTABLE + m.STORE_VT0 + m.STORE_VT1 + m.ARRAY + m.LOAD_RAX + m.STORE_P1
    def test_rebound_lo_moves_entry_table(self):
        orig = m.LO; m.LO = 0x9000
        try:
            self.assertEqual(m.RdiClobber().table(self._code()), [(None, 0x1107), (16, 0x1107)])
        finally:
            m.LO = orig
    def test_well_formed_control(self):
        self.assertEqual(m.RdiClobber().table(self._code()), [(None, 0x1107), (16, 0x1107)])
if __name__ == "__main__":
    unittest.main()
