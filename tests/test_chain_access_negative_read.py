import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "tools"))

import re015_chain_codec_115
import re11_access_list115

DATA = bytes(i % 256 for i in range(1024))


class NegativeReadTest(unittest.TestCase):
    def test_chain_codec_refuses_negative(self):
        image = re015_chain_codec_115.Image.__new__(re015_chain_codec_115.Image)
        image.data = DATA
        image.secs = [{"address": 0x1000, "size": 1024, "offset": 0}]
        with self.assertRaises(re015_chain_codec_115.Reject):
            image.read(0x1064, -924)
        with self.assertRaises(re015_chain_codec_115.Reject):
            image.read(-1, 1)
        with self.assertRaises(re015_chain_codec_115.Reject):
            image.read(0x1000, True)
        self.assertEqual(image.read(0x1000, 4), DATA[:4])
        self.assertEqual(image.read(0x1000, 0), b"")

    def test_access_list_refuses_negative(self):
        image = re11_access_list115.Image.__new__(re11_access_list115.Image)
        image.data = DATA
        image.mapped = [(0x1000, 0, 1024, ".text")]
        with self.assertRaises(re11_access_list115.ToolError):
            image.read(0x1064, -924)
        with self.assertRaises(re11_access_list115.ToolError):
            image.read(-1, 1)
        with self.assertRaises(re11_access_list115.ToolError):
            image.read(0x1000, True)
        self.assertEqual(image.read(0x1000, 4), DATA[:4])
        self.assertEqual(image.read(0x1000, 0), b"")


if __name__ == "__main__":
    unittest.main()
