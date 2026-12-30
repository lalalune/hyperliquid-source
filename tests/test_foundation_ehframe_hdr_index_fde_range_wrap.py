import importlib.util, os, pathlib, unittest
TOOL = "foundation_ehframe_hdr_index"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def _buf(self, start, size):
        import struct
        cie_body = struct.pack('<I', 0) + bytes([1, 0, 1, 0x78, 16])
        cie_rec = struct.pack('<I', len(cie_body) + 3) + cie_body + b'\0\0\0'
        fde_body = struct.pack('<I', len(cie_rec) + 4) + struct.pack('<Q', start) + struct.pack('<Q', size)
        return cie_rec + struct.pack('<I', len(fde_body)) + fde_body
    def test_defect(self):
        with self.assertRaises(m.DerivationError):
            m.parse_eh_frame(self._buf(2**64 - 8, 16), 0x1000)
    def test_control(self):
        fdes = m.parse_eh_frame(self._buf(0x2000, 16), 0x1000)
        self.assertEqual((fdes[0]['start'], fdes[0]['size']), (0x2000, 16))

if __name__ == "__main__":
    unittest.main()
