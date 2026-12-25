import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import transport_lz4_stream_api_115 as lz4  # noqa: E402
import transport_peer_count_115 as peer  # noqa: E402


class PfTests(unittest.TestCase):
    def test_lz4_stream_pf_from_result_low_byte(self):
        # PF is even parity of result & 0xff; jp/jnp decode to cc 'p'/'np'.
        for result, expected in [(3, 1), (2, 0), (0xFF, 1), (0x100, 1), (0x101, 0)]:
            with self.subTest(result=result):
                m = lz4.Machine(None, 0, 0)
                m.flags["pf"] = None  # stale flag cannot pass by accident
                m.set_logic(result, 64)
                self.assertEqual(m.flags["pf"], expected)
                self.assertEqual(m.cond("p"), expected)
                self.assertEqual(m.cond("np"), 1 - expected)
        m = lz4.Machine(None, 0, 0)
        m.flags["pf"] = None
        self.assertEqual(m.set_add(1, 2, 64, False), 3)
        self.assertEqual((m.flags["pf"], m.cond("p"), m.cond("np")), (1, 1, 0))
        m.flags["pf"] = None
        self.assertEqual(m.set_add(3, 1, 64, True), 2)
        self.assertEqual((m.flags["pf"], m.cond("p"), m.cond("np")), (0, 0, 1))

    def test_peer_count_pf_from_result_low_byte(self):
        cases = [("add", 1, 2, 1), ("add", 1, 1, 0), ("sub", 3, 1, 0),
                 ("cmp", 3, 1, 0), ("xor", 0xFF, 0, 1), ("and", 0x0F, 0xFF, 1),
                 ("or", 1, 2, 1), ("test", 1, 0xFF, 0), ("add", 0xFF, 1, 1)]
        for op, a, b, expected in cases:
            with self.subTest(op=op, a=a, b=b):
                m = peer.Machine(None, [])
                m.fresh()
                m.f["p"] = None  # stale flag cannot pass by accident
                m.alu(op, a, b, 8)
                self.assertEqual(m.f["p"], expected)
                self.assertEqual(bool(m.cond("p")), bool(expected))
                self.assertEqual(bool(m.cond("np")), not expected)


if __name__ == "__main__":
    unittest.main()
