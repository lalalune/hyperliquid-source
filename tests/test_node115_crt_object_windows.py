import importlib.util
from pathlib import Path
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-002-node115-crt-object-windows/windows.py"


class CrtObjectWindows(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location("crt_object_windows", PACKET)
        self.packet = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.packet)

    def test_committed_bodies_windows_and_callers(self):
        self.packet.verify()

    def test_body_end_trims_only_trailing_fill(self):
        self.assertEqual(self.packet.body_end(bytes.fromhex("90c30f1f00")), 2)
        with self.assertRaises(AssertionError):
            self.packet.body_end(bytes.fromhex("c30f1f"))


if __name__ == "__main__":
    unittest.main()
