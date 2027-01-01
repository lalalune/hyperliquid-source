import tempfile
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'tests/test_build_mode_arg_selection.py'
MARKER = 'def tearDownClass(cls):'
ABSENT = 'generate(TARGET, cls.regen_dir)\n\n    def test_records_match_artifact'
class ResourceCleanupTest(unittest.TestCase):
    def test_fix_marker_present_and_old_pattern_gone(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn(MARKER, src)
        self.assertNotIn(ABSENT, src)
    def test_finally_unlink_positive_control(self):
        # Positive control: a delete=False temp recorded before the write is
        # removed by the finally even when the write/replace step raises,
        # and missing_ok makes the successful-replace path a no-op.
        with tempfile.TemporaryDirectory() as td:
            cache = Path(td)
            temp_path = None
            try:
                with tempfile.NamedTemporaryFile(dir=cache, delete=False) as temp:
                    temp_path = Path(temp.name)
                    temp.write(b"data")
                raise OSError("simulated replace failure")
            except OSError:
                pass
            finally:
                if temp_path is not None:
                    temp_path.unlink(missing_ok=True)
            self.assertEqual(list(cache.iterdir()), [])
            temp_path.unlink(missing_ok=True)  # already gone: no error
    def test_handle_close_positive_control(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "node.out"
            handle = out.open("w")
            handle.write("serving: bind=127.0.0.1:1234" + chr(10))
            handle.close()
            self.assertTrue(handle.closed)
            self.assertIn("bind=127.0.0.1:1234", out.read_text())
if __name__ == "__main__":
    unittest.main()
