import importlib.util, os, pathlib, unittest
TOOL = "record_reset_51d80_115"
_here = pathlib.Path(__file__).resolve().parent
_path = pathlib.Path(__file__).resolve().parents[1] / "tools" / (TOOL + ".py")
_spec = importlib.util.spec_from_file_location(TOOL, _path)
m = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(m)

class T(unittest.TestCase):
    def _run(self, temp):
        obj = {"flag_0x333": 0}
        record = {"byte_0x00": 1, "ptr_0x08": None}
        events = []
        return m.record_reset(obj, record,
                              lambda slot, rec: temp,
                              lambda *a: events.append(("emit", a)),
                              events), record, events
    def test_defect(self):
        # Inline flag set but pointer is a heap buffer: emit would
        # run through it and disposal would free nothing.
        with self.assertRaises(ValueError):
            self._run(m.TempString("heap-buffer", 10, True))
    def test_control(self):
        result, record, events = self._run(
            m.TempString("temp+0x10", 5, True))
        self.assertEqual(result, "returned")
        self.assertEqual(record["byte_0x00"], 0)
        self.assertIn("temp inline: no free", events)

if __name__ == "__main__":
    unittest.main()
