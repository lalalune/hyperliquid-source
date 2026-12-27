import pathlib, sys, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import element_reset_115 as m

def make_obj(block):
    return {
        "dword_0x00": 1, "buf_0x08": bytearray(b"x"), "qword_0x10": 1,
        "field_0x20": 7, "buf_0x28": bytearray(b"x"), "qword_0x30": 1,
        "block_0x48": block,
        "array_0x80": {"elements": [], "live": 0},
        "list_0xa8": {"head": None, "field_0xb0": 0, "field_0xb8": 0, "field_0xc0": 9},
        "array_0xc8": {"elements": [], "live": 0},
        "array_0xe0": {"elements": [], "live": 0},
        "field_0xf8": 3, "field_0x100": 0, "field_0x110": 4, "field_0x118": 0,
        "field_0x128": 1, "field_0x130": 1, "field_0x134": 1, "field_0x140": 1,
        "buf_0x138": bytearray(b"x"), "field_0x158": 1, "field_0x15c": 1,
        "field_0x168": 1, "buf_0x160": bytearray(b"x"),
    }

class BlockTail(unittest.TestCase):
    def test_longer_buffer_tail_preserved(self):
        block = bytearray(b"\xff" * 0x40)
        m.element_reset(make_obj(block), lambda arg: None)
        self.assertEqual(bytes(block[0x1c:0x20]), b"\xff" * 4)
        self.assertEqual(bytes(block[:0x1c]), bytes(0x1c))
        self.assertEqual(bytes(block[0x20:0x38]), bytes(0x18))
        self.assertEqual(bytes(block[0x38:]), b"\xff" * 8)
    def test_exact_block_unchanged(self):
        block = bytearray(b"\xff" * 0x38)
        m.element_reset(make_obj(block), lambda arg: None)
        self.assertEqual(bytes(block[0x1c:0x20]), b"\xff" * 4)
        self.assertEqual(sum(block[:0x1c]) + sum(block[0x20:]), 0)

if __name__ == "__main__":
    unittest.main()
