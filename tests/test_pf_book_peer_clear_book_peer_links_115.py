import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import book_peer_clear_115 as clear  # noqa: E402
import book_peer_links_115 as links  # noqa: E402


class PfTests(unittest.TestCase):
    def check(self, module):
        # PF is even parity of result & 0xFF; condition(10) is jp, (11) jnp.
        for result, expected in [(3, True), (2, False), (0xFF, True),
                                 (0x100, True), (0x101, False)]:
            with self.subTest(module=module.__name__, result=result):
                m = module.Machine(None)
                m.pf = None  # stale flag cannot pass by accident
                m.set_logic(result, 8)
                self.assertIs(m.pf, expected)
                self.assertIs(m.condition(10), expected)
                self.assertIs(m.condition(11), not expected)
        m = module.Machine(None)
        m.pf = None
        self.assertEqual(m.add_sub(1, 2, 0, 8, False), 3)
        self.assertIs(m.pf, True)
        self.assertIs(m.condition(10), True)
        m.pf = None
        self.assertEqual(m.add_sub(3, 1, 0, 8, True), 2)
        self.assertIs(m.pf, False)
        self.assertIs(m.condition(10), False)
        m.pf = None
        self.assertEqual(m.add_sub(0xFF, 1, 0, 1, False), 0)
        self.assertIs(m.pf, True)
        self.assertIs(m.condition(11), False)

    def test_book_peer_clear_pf_from_result_low_byte(self):
        self.check(clear)

    def test_book_peer_links_pf_from_result_low_byte(self):
        self.check(links)


if __name__ == "__main__":
    unittest.main()
