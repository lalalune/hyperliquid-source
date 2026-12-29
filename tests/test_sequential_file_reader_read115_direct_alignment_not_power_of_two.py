import importlib.util, os, pathlib, unittest
TOOL = "sequential_file_reader_read115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def test_defect(self):
        reader = m.SeqFileReader(
            raw_file=m.File(use_direct_io=True, alignment=0))
        with self.assertRaises(ValueError):
            m.sequential_read(reader, 10, bytearray(10), m.IO_TOTAL)
    def test_control(self):
        reader = m.SeqFileReader(raw_file=m.File(
            use_direct_io=True, alignment=4096,
            positioned_script=[{"bytes": "01020304"}]))
        scratch = bytearray(4)
        status, result, events = m.sequential_read(
            reader, 4, scratch, m.IO_TOTAL)
        self.assertEqual(status["code"], 0)
        self.assertEqual(result["size"], 4)
        self.assertEqual(bytes(scratch), b"\x01\x02\x03\x04")

if __name__ == "__main__":
    unittest.main()
