"""compress_direct must return the whole frame for large incompressible
input: the old one-shot len(data) + 1024 output buffer is below the
zstd bound (a block header per 128 KiB raw block), so ~48 MiB of
random data filled it with ret > 0 still to flush and tripped the
assert instead of returning a frame."""
import hashlib
import random
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import zstd_stream_methods115 as m


class CompressDirectLargeTest(unittest.TestCase):
    def test_large_incompressible_round_trip(self):
        data = random.Random(115).randbytes(48 << 20)
        frame = m.compress_direct(data)
        self.assertGreater(len(frame), len(data) + 1024)
        self.assertTrue(m.frame_has_checksum(frame))
        back = m.decompress_direct(frame)
        self.assertEqual(hashlib.sha256(back).hexdigest(),
                         hashlib.sha256(data).hexdigest())

    def test_small_and_empty_still_round_trip(self):
        for data in (b"", b"a", b"hello world" * 100):
            self.assertEqual(m.decompress_direct(m.compress_direct(data)), data)


if __name__ == "__main__":
    unittest.main()
