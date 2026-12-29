"""verify_binary claims to check the FDE bodies against the census
targets; it must refuse a file whose bodies do not hash to them."""
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import crc32c_extend_combine115 as tool  # noqa: E402


class VerifyBinaryTests(unittest.TestCase):
    def test_truncated_binary_is_refused(self):
        with tempfile.TemporaryDirectory() as td:
            fake = Path(td) / "hl-node"
            fake.write_bytes(bytes(100))
            with self.assertRaises(ValueError):
                tool.verify_binary(fake)

    def test_matching_bodies_return_their_hashes(self):
        import hashlib
        blob = bytearray(0x61C26C9)
        targets = {}
        for start, end in ((0x61C21D0, 0x61C23B9), (0x61C2600, 0x61C26C9)):
            blob[start - 0x1000:end - 0x1000] = bytes([start & 0xFF]) * (end - start)
            targets[start] = hashlib.sha256(
                bytes(blob[start - 0x1000:end - 0x1000])).hexdigest()
        with tempfile.TemporaryDirectory() as td:
            fake = Path(td) / "hl-node"
            fake.write_bytes(bytes(blob))
            with mock.patch.object(tool, "census_targets", return_value=targets):
                self.assertEqual(tool.verify_binary(fake), targets)


if __name__ == "__main__":
    unittest.main()
