import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import re007_json_identifier_reader_115 as m

START = 0x1000
WORDS = {0x3000: b"norm", 0x3004: b"noCr", 0x3008: b"stri"}

class FakeImage:
    def __init__(self, body):
        self.body = body
    def read(self, va, size):
        if va == START:
            return self.body[:size]
        if va in WORDS:
            return WORDS[va][:size]
        raise m.Reject("outside")

def pattern(body, off, word_va):
    body[off] = 0x3B
    body[off + 1] = 0x05
    struct.pack_into("<i", body, off + 2, word_va - (START + off + 6))

class CensusTail(unittest.TestCase):
    def test_third_word_in_final_six_bytes(self):
        body = bytearray(0x30)
        pattern(body, 0, 0x3000)
        pattern(body, 6, 0x3004)
        pattern(body, len(body) - 6, 0x3008)
        rows, scanned = m.family_scan(FakeImage(bytes(body)),
                                      [{"start": START, "end": START + len(body)}])
        self.assertEqual(scanned, 1)
        self.assertEqual(rows, [(START, len(body), "noCr,norm,stri")])
    def test_two_words_still_excluded(self):
        body = bytearray(0x30)
        pattern(body, 0, 0x3000)
        pattern(body, 6, 0x3004)
        rows, _ = m.family_scan(FakeImage(bytes(body)),
                                [{"start": START, "end": START + len(body)}])
        self.assertEqual(rows, [])

if __name__ == "__main__":
    unittest.main()
