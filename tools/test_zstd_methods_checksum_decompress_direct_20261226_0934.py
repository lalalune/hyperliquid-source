import sys, types
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))

import unittest
import zstd_stream_methods115 as z
class T(unittest.TestCase):
    def test_checksum_descriptor(self):
        frame=z.compress_direct(b'hello')
        self.assertTrue(z.frame_has_checksum(frame))
        stripped=bytearray(frame); stripped[4]&=~0x04
        self.assertFalse(z.frame_has_checksum(bytes(stripped)))
        self.assertFalse(z.frame_has_checksum(b'\x28\xb5'))
    def test_decompress_direct_full(self):
        data=b'A'*2_000_000
        self.assertEqual(z.decompress_direct(z.compress_direct(data)),data)
        two=z.compress_direct(b'hello ')+z.compress_direct(b'world')
        self.assertEqual(z.decompress_direct(two),b'hello world')
        with self.assertRaises(RuntimeError):
            z.decompress_direct(z.compress_direct(b'hello')[:6])
        with self.assertRaises(RuntimeError):
            z.decompress_direct(b'')
if __name__=='__main__': unittest.main()
