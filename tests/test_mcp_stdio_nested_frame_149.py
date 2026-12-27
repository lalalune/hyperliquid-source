import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))

import mcp_stdio as m
class T(unittest.TestCase):
    def test_deeply_nested_frame_is_runtime_error(self):
        frame=b'['*5000+b']'*5000+b'\n'
        with self.assertRaises(RuntimeError):
            m._parse_frame(frame)
    def test_plain_frame_still_parses(self):
        self.assertEqual(m._parse_frame(b'{"id":1,"result":2}\n')['result'],2)
if __name__=='__main__': unittest.main()
