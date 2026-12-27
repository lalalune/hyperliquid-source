"""Check the result span and cleanup paths without executing the capture."""
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-i3927-freeze-return-115"
spec = importlib.util.spec_from_file_location("freeze_layout", PACKET / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


@unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").exists(), "node #115 binary required")
class FreezeReturn(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inputs = v.read(v.uc.load_target())

    def test_span(self):
        rows = v.inspect(*self.inputs)
        self.assertEqual(rows[-1], (0x1327, 248, 1))
        self.assertEqual(sum(width for _, _, width in rows), 249)

    def reject(self, index, offset, message):
        inputs = list(self.inputs)
        body = bytearray(inputs[index])
        body[offset] ^= 1
        inputs[index] = bytes(body)
        with self.assertRaisesRegex(ValueError, message):
            v.inspect(*inputs)

    def test_writer_call(self):
        self.reject(0, 0x206, "call")

    def test_forwarded_call(self):
        self.reject(1, 0x51, "call")

    def test_store_overlap(self):
        self.reject(2, 0x1264, "coverage")

    def test_final_flag(self):
        self.reject(2, 0x1329, "mov byte")

    def test_bundle_stride(self):
        self.reject(3, 0x1b, "imul")

    def test_outcome_stride(self):
        self.reject(4, 0x4b, "add rbx")


if __name__ == "__main__":
    unittest.main()
