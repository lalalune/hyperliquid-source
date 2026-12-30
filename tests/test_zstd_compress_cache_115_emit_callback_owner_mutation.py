import importlib.util, os, pathlib, unittest
TOOL = "zstd_compress_cache_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)
class T(unittest.TestCase):
    def test_defect(self):
        owner = {"kind": 7, "flag18": 1}
        emitted = []
        def emit(record_type, payload):
            emitted.append(payload)
            owner["kind"] = 9
            owner["flag18"] = 0
            return 0
        status = m.add_compression_type_record(
            owner, emit, lambda: {"fields": {}}, m.set_parameter)
        self.assertEqual(status, 0)
        self.assertEqual(emitted, [(7).to_bytes(4, "little")])
        self.assertIsNotNone(owner["holder"])
        self.assertEqual(owner["holder"]["kind_byte"], 7)
        self.assertEqual(owner["array"], {"size": 0x7FF5})
    def test_control(self):
        owner = {"kind": 7, "flag18": 1}
        emitted = []
        def emit(record_type, payload):
            emitted.append(payload)
            return 0
        status = m.add_compression_type_record(
            owner, emit, lambda: {"fields": {}}, m.set_parameter)
        self.assertEqual(status, 0)
        self.assertEqual(emitted, [(7).to_bytes(4, "little")])
        self.assertIsNotNone(owner["holder"])
        self.assertEqual(owner["holder"]["kind_byte"], 7)
        self.assertEqual(owner["array"], {"size": 0x7FF5})
if __name__ == "__main__":
    unittest.main()
