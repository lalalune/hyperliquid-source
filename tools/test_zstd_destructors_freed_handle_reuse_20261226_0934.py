import sys, types
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))

import unittest
import zstd_stream_destructors115 as z
class T(unittest.TestCase):
    def test_reused_handle_frees(self):
        r=z.CtxRegistry()
        for _ in range(5):
            h=r.create_ccctx(); r.free_ccctx(h)
            h2=r.create_ccctx(); r.free_ccctx(h2)  # must not raise
            with self.assertRaises(z.DoubleFree):
                r.free_ccctx(h2)
        for _ in range(5):
            h=r.create_dctx(); r.free_dctx(h)
            h2=r.create_dctx(); r.free_dctx(h2)
if __name__=='__main__': unittest.main()
