import importlib.util, os, pathlib, unittest
import sys, types
TOOL = "test_abci_block_root115_vcall_disp8"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_stub = types.ModuleType("abci_block_root115")
def _decode_transfer(image, va, kind):
    data = image.read(va, 8)
    if kind == "vcall":
        if data[3] >= 0x80:
            raise ValueError("negative displacement")
        return {"target": hex(data[3]), "target_type": "vtable_offset", "bytes_hex": data[:4].hex()}
    return {"target": hex(va), "target_type": kind, "bytes_hex": data[:4].hex()}
_stub.decode_transfer = _decode_transfer
sys.modules["abci_block_root115"] = _stub
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_rebound_fakeimage_double_swaps_image(self):
        class Evil:
            def __init__(self, raw): pass
            def read(self, va, size, executable=False): return bytes.fromhex("41ff5500").ljust(8, b"\x90")[:size]
            def offset(self, va, size, executable=False): return va
            def containing_fde(self, va): return None
        orig = m.FakeImage; m.FakeImage = Evil
        try:
            self.assertEqual(m.VcallDisplacement().row("41ff5518")["target"], "0x18")
        finally:
            m.FakeImage = orig
    def test_well_formed_control(self):
        row = m.VcallDisplacement().row("41ff5518")
        self.assertEqual((row["target"], row["target_type"]), ("0x18", "vtable_offset"))
        with self.assertRaises(ValueError):
            m.VcallDisplacement().row("41ff55f8")
if __name__ == "__main__":
    unittest.main()
