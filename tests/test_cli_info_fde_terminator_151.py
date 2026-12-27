import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))

import struct
import cli_info_dispatch as m
def frame(terminator):
    cie_body=bytes([1])+b'zR\0'+bytes([1,0x7c,16,1,0x1b])+b'\0\0\0'
    cie=struct.pack('<II',4+len(cie_body),0)+cie_body
    fde_pos=len(cie); field=fde_pos+8
    raw=0x2000-(0x1000+field)
    fde_body=struct.pack('<ii',raw,0x10)+b'\0'+b'\0\0\0'
    fde=struct.pack('<II',4+len(fde_body),fde_pos+4)+fde_body
    return cie+fde+(struct.pack('<I',0) if terminator else b'')
def parse(data):
    return m.parse_fdes(data,{'offset':0,'addr':0x1000,'size':len(data)})
class T(unittest.TestCase):
    def test_missing_terminator_rejected(self):
        with self.assertRaises(AssertionError):
            parse(frame(False))
    def test_terminated_frame_parses(self):
        self.assertEqual(parse(frame(True)),[(0x2000,0x2010)])
if __name__=='__main__': unittest.main()
