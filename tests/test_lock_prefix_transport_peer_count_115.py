import pathlib,sys,unittest
ROOT=pathlib.Path(__file__).resolve().parents[1]; sys.path.insert(0,str(ROOT/"tools"))
import transport_peer_count_115 as target
class T(unittest.TestCase):
    def dec(self,code): return target.decode(bytes(code)+b'\x90'*16,0x1000,0x1000)
    def test_lock_non_lockable_refused(self):
        for code in (b"\xf0\x89\x18",b"\xf0\x01\xd8",b"\xf0\x90"):
            with self.assertRaises(Exception,msg=code.hex()): self.dec(code)
    def test_lock_lockable_memory_ok(self):
        self.assertEqual(self.dec(b"\xf0\x01\x18").op,"add")
        self.assertEqual(self.dec(b"\x01\x18").op,"add")
        self.assertEqual(self.dec(b"\xf0\xff\x00").op,"inc")
if __name__=="__main__": unittest.main()
