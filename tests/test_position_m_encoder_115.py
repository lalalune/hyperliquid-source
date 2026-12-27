import importlib.util, struct, sys, types, unittest
from pathlib import Path
for _n in ("artifacts","elf_index"):
    _m=types.ModuleType(_n); sys.modules[_n]=_m
sys.modules["artifacts"].ROOT=Path("."); sys.modules["artifacts"].check=lambda c,msg:None
sys.modules["artifacts"].manifest_item=lambda *a,**k:{}
sys.modules["elf_index"].sections=lambda data:[]
_p=Path(__file__).resolve().parents[1]/"tools"/"position_m_encoder_115.py"
_s=importlib.util.spec_from_file_location("position_m_encoder_115",_p); m=importlib.util.module_from_spec(_s); _s.loader.exec_module(m)
class DuplicateMemcpySlot(unittest.TestCase):
    def _setup(self,nrec):
        # layout: dynsym at 0 (entry1 at 24, name_off=1), dynstr at 48, rela at 64
        data=bytearray(64+24*nrec)
        struct.pack_into("<I",data,24,1)
        data[48:56]=b"\0memcpy\0"
        for i in range(nrec):
            struct.pack_into("<QQq",data,64+24*i,m.MEMCPY_SLOT,(1<<32)|6,0)
        secs=[{"name":".dynsym","type":11,"offset":0,"size":48},
              {"name":".dynstr","type":3,"offset":48,"size":8},
              {"name":".rela.dyn","type":4,"offset":64,"size":24*nrec}]
        m.sections=lambda d:secs
        call=b"\xff\x15"+struct.pack("<i",m.MEMCPY_SLOT-(0x4648da8+6))
        m.read_va=lambda d,va,n:call[:n]
        return bytes(data)
    def test_duplicate_slot_refused(self):
        with self.assertRaises(ValueError):
            m.memcpy_slot(self._setup(2))
    def test_single_record_unchanged(self):
        self.assertEqual(m.memcpy_slot(self._setup(1))["symbol"],"memcpy")
if __name__=="__main__": unittest.main()
