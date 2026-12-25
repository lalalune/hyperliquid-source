import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "tools"))

import action_router_115
import vault_move_115

DATA = bytes(i % 256 for i in range(1024))


class NegativeReadTest(unittest.TestCase):
    def test_vault_refuses_negative(self):
        image = vault_move_115.Image.__new__(vault_move_115.Image)
        image.data = DATA
        image.mapped = [(0x1000, 0, 1024, ".text")]
        with self.assertRaises(vault_move_115.ToolError):
            image.read(0x1064, -924)
        with self.assertRaises(vault_move_115.ToolError):
            image.read(-1, 1)
        with self.assertRaises(vault_move_115.ToolError):
            image.read(0x1000, True)
        self.assertEqual(image.read(0x1000, 4), DATA[:4])
        self.assertEqual(image.read(0x1000, 0), b"")

    def test_action_router_refuses_negative(self):
        image = action_router_115.Image.__new__(action_router_115.Image)
        image.parts = [(0x1000, DATA)]
        image.patches = {}
        with self.assertRaises(ValueError):
            image.read(0x1064, -1)
        with self.assertRaises(ValueError):
            image.read(-1, 1)
        self.assertEqual(image.read(0x1000, 4), DATA[:4])
        self.assertEqual(image.read(0x1000, 0), b"")


if __name__ == "__main__":
    unittest.main()
