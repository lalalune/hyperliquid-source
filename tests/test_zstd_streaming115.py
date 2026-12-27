#!/usr/bin/env python3
import importlib.util, os, unittest
ROOT=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_spec=importlib.util.spec_from_file_location("zstd_streaming115", os.path.join(ROOT,"tools","zstd_streaming115.py"))
mod=importlib.util.module_from_spec(_spec); _spec.loader.exec_module(mod)

class OverrunTest(unittest.TestCase):
    def frame(self):
        with mod.StreamingCompress.create(7,bytes(48),2,64) as c:
            out=bytearray(64); ret,pos=c.compress(b"hello",5,out)
            self.assertEqual(ret,0); return bytes(out[:pos])
    def test_uncompress_oversize_claim_rejected(self):
        frame=self.frame()
        with mod.StreamingUncompress.create(7,2,64) as u:
            with self.assertRaises(ValueError):
                u.uncompress(frame,len(frame)+50,bytearray(64))
            with self.assertRaises(ValueError):
                u.uncompress(frame,-1,bytearray(64))
            out=bytearray(64); ret,pos=u.uncompress(frame,len(frame),out)
            self.assertEqual((ret,bytes(out[:pos])),(0,b"hello"))
    def test_compress_oversize_and_small_output_rejected(self):
        with mod.StreamingCompress.create(7,bytes(48),2,64) as c:
            with self.assertRaises(ValueError):
                c.compress(b"hi",100,bytearray(64))
            small=bytearray(2)
            with self.assertRaises(ValueError):
                c.compress(b"hello world hello",17,small)
            self.assertEqual(len(small),2)
if __name__=="__main__": unittest.main()
