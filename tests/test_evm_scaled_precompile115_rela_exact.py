"""Fail-closed controls for evm_scaled_precompile115 table lookups."""
import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import evm_scaled_precompile115 as subject

def rela(*e): return b''.join(struct.pack('<QQq',o,i,a) for o,i,a in e)
def sec(name,typ,off,size): return {'name':name,'type':typ,'offset':off,'size':size,'address':0}

def rel_fixture(extra=()):
    dyn=rela((0x2000,8,0x3000)); plt=rela((0x2008,7,0))
    data=bytearray(512); data[64:64+len(dyn)]=dyn; data[128:128+len(plt)]=plt
    secs=[sec('.rela.dyn',4,64,len(dyn)),sec('.rela.plt',4,128,len(plt))]
    return bytes(data),secs+list(extra)

def sym_fixture(extra=()):
    data=bytearray(512)
    strings=b'\0memcpy\0'; data[64:64+len(strings)]=strings
    syms=bytes(24)+struct.pack('<IBBHQQ',1,0x12,0,0,0,0)
    data[128:128+len(syms)]=syms
    rel=rela((0x2000,(1<<32)|6,0)); data[256:256+len(rel)]=rel
    secs=[sec('.dynstr',3,64,len(strings)),sec('.dynsym',11,128,len(syms)),
          sec('.rela.dyn',4,256,len(rel))]
    return bytes(data),secs+list(extra)

class RelaExactTest(unittest.TestCase):
    def test_valid_relative_is_read(self):
        data,secs=rel_fixture()
        out=subject.relative_relocations(data,secs,{0x2000})
        self.assertEqual(out[0x2000]['addend_va'],'0x3000')
    def test_duplicate_rela_dyn_name_is_refused(self):
        data,secs=rel_fixture([sec('.rela.dyn',4,192,0)])
        with self.assertRaises(ValueError):
            subject.relative_relocations(data,secs,{0x2000})
    def test_progbits_shadow_rela_dyn_is_refused(self):
        data,secs=rel_fixture([sec('.rela.dyn',1,192,24)])
        with self.assertRaises(ValueError):
            subject.relative_relocations(data,secs,{0x2000})
    def test_duplicate_rela_plt_name_is_refused(self):
        data,secs=rel_fixture([sec('.rela.plt',4,192,0)])
        with self.assertRaises(ValueError):
            subject.relative_relocations(data,secs,{0x2000})
    def test_valid_dynamic_symbol_is_read(self):
        data,secs=sym_fixture()
        out=subject.dynamic_symbol_relocation(data,secs,0x2000,'memcpy')
        self.assertEqual(out['symbol_name'],'memcpy')
    def test_shadow_dynsym_name_is_refused(self):
        data,secs=sym_fixture([sec('.dynsym',1,320,24)])
        with self.assertRaises(ValueError):
            subject.dynamic_symbol_relocation(data,secs,0x2000,'memcpy')
    def test_shadow_dynstr_name_is_refused(self):
        data,secs=sym_fixture([sec('.dynstr',1,320,8)])
        with self.assertRaises(ValueError):
            subject.dynamic_symbol_relocation(data,secs,0x2000,'memcpy')
    def test_duplicate_rela_name_in_symbol_lookup_is_refused(self):
        data,secs=sym_fixture([sec('.rela.dyn',4,320,0)])
        with self.assertRaises(ValueError):
            subject.dynamic_symbol_relocation(data,secs,0x2000,'memcpy')
    def test_wrong_typed_dynsym_only_is_refused(self):
        data,secs=sym_fixture()
        secs[1]=sec('.dynsym',1,128,48)
        with self.assertRaises(ValueError):
            subject.dynamic_symbol_relocation(data,secs,0x2000,'memcpy')
    def test_duplicate_selected_slot_is_refused(self):
        data,secs=rel_fixture()
        dup=rela((0x2000,8,0x9999))
        data=bytearray(data); data[128:128+len(dup)]=dup
        with self.assertRaises(ValueError):
            subject.relative_relocations(bytes(data),secs,{0x2000})
if __name__=='__main__': unittest.main()
