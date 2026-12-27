import pathlib, sys, unittest
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import default_name_115 as m
class T(unittest.TestCase):
    def test_negative_length_is_huge_qword_not_tail_slice(self):
        s = m.SsoString(ptr=1, length=-1, buf=b"nullptr\x00")
        with self.assertRaises(ValueError):
            s.bytes()
    def test_short_buffer_refused_not_truncated(self):
        with self.assertRaises(ValueError):
            m.SsoString(ptr=1, length=20, buf=b"abc").bytes()
    def test_wide_length_wraps_and_eq_uses_bytes(self):
        a = m.SsoString(ptr=1, length=(1 << 64) + 3, buf=b"abcX")
        b = m.SsoString(ptr=1, length=3, buf=b"abcY")
        self.assertEqual(a.bytes(), b"abc")
        self.assertEqual(a, b)
if __name__ == "__main__":
    unittest.main()
