"""Fail-closed controls for tls_lock_id_static section/relocation lookups."""
import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import tls_lock_id_static as subject
import elf_index

def elf(sections):
    names=b'\0'; offsets={}
    for name,_t,_p in sections:
        if name not in offsets:
            offsets[name]=len(names); names+=name.encode()+b'\0'
    shstr=len(names); names+=b'.shstrtab\0'
    body=bytearray(b'\x7fELF\x02\x01'+b'\0'*58); rows=[(0,0,0,0,0,'')]; addrs={}
    for name,typ,payload in sections:
        off=len(body); body+=payload; addrs.setdefault(name,0x1000+off)
        rows.append((offsets[name],typ,0x1000+off,off,len(payload),name))
    soff=len(body); body+=names; rows.append((shstr,3,0,soff,len(names),'.shstrtab'))
    shoff=len(body)
    for no,typ,addr,off,size,sname in rows:
        body+=struct.pack('<IIQQQQIIQQ',no,typ,0 if sname.startswith(('.rela.debug','.rel.debug')) else 2 if typ in (4,9,11) or sname=='.dynstr' else 6 if typ==1 else 0,addr,off,size,0,0,1,24 if typ==4 else 16 if typ==9 else 24 if typ==11 else 0)
    struct.pack_into('<Q',body,40,shoff); struct.pack_into('<HHH',body,58,64,len(rows),len(rows)-1)
    return bytes(body),addrs

def rela(*e): return b''.join(struct.pack('<QQq',o,i,a) for o,i,a in e)
def rel(*e): return b''.join(struct.pack('<QQ',o,i) for o,i in e)

TEXT=('.text',1,b'\xc3')
RELA=('.rela.dyn',4,rela((0x2000,8,0x3000)))
def relocs(data): return subject.relocations(data)

class RelaExactTest(unittest.TestCase):
    def test_valid_rela_dyn_is_read(self):
        data,_=elf([TEXT,RELA])
        self.assertEqual(relocs(data),{0x2000:(8,0x3000)})
    def test_distinct_rela_plt_jump_slot_is_read(self):
        data,_=elf([TEXT,RELA,('.rela.plt',4,rela((0x2008,7,0)))])
        self.assertEqual(relocs(data),{0x2000:(8,0x3000),0x2008:(7,0)})
    def test_distinct_rela_plt_relative_is_read(self):
        data,_=elf([TEXT,RELA,('.rela.plt',4,rela((0x2008,8,0x3008)))])
        self.assertEqual(relocs(data),{0x2000:(8,0x3000),0x2008:(8,0x3008)})
    def test_distinct_rel_plt_jump_slot_is_not_entered(self):
        data,_=elf([TEXT,RELA,('.rel.plt',9,rel((0x2008,7)))])
        self.assertEqual(relocs(data),{0x2000:(8,0x3000)})
    def test_progbits_shadow_rela_dyn_is_refused(self):
        data,_=elf([TEXT,RELA,('.rela.dyn',1,rela((0x2008,8,2)))])
        with self.assertRaises(ValueError): relocs(data)
    def test_progbits_rela_dyn_only_is_not_a_table(self):
        data,_=elf([TEXT,('.rela.dyn',1,rela((0x2000,8,0x3000)))])
        self.assertEqual(relocs(data),{})
    def test_duplicate_rela_section_is_refused(self):
        data,_=elf([TEXT,RELA,('.rela.dyn',4,rela((0x2008,8,2)))])
        with self.assertRaises(ValueError): relocs(data)
    def test_duplicate_relative_slot_is_refused(self):
        data,_=elf([TEXT,('.rela.dyn',4,rela((0x2000,8,1),(0x2000,8,2)))])
        with self.assertRaises(ValueError): relocs(data)
    def test_relative_then_glob_dat_slot_is_refused(self):
        data,_=elf([TEXT,('.rela.dyn',4,rela((0x2000,8,0x3000),(0x2000,6,0)))])
        with self.assertRaises(ValueError): relocs(data)
    def test_shadow_glob_dat_in_rela_plt_is_refused(self):
        data,_=elf([TEXT,RELA,('.rela.plt',4,rela((0x2000,6,0)))])
        with self.assertRaises(ValueError): relocs(data)
    def test_shadow_jump_slot_in_rel_plt_is_refused(self):
        data,_=elf([TEXT,RELA,('.rel.plt',9,rel((0x2000,7)))])
        with self.assertRaises(ValueError): relocs(data)
    def test_rel_relative_is_refused(self):
        data,_=elf([TEXT,RELA,('.rel.dyn',9,rel((0x2008,8)))])
        with self.assertRaises(ValueError): relocs(data)
    def test_truncated_rel_is_refused(self):
        data,_=elf([TEXT,RELA,('.rel.plt',9,rel((0x2008,7))+b'\0'*8)])
        with self.assertRaises(ValueError): relocs(data)
    def test_relative_with_symbol_index_is_refused(self):
        data,_=elf([TEXT,('.rela.dyn',4,rela((0x2000,(7<<32)|8,0x3000)))])
        with self.assertRaises(ValueError): relocs(data)
    def test_negative_addend_is_refused(self):
        data,_=elf([TEXT,('.rela.dyn',4,rela((0x2000,8,-1)))])
        with self.assertRaises(ValueError): relocs(data)
    def test_truncated_rela_is_refused(self):
        data,_=elf([TEXT,('.rela.dyn',4,rela((0x2000,8,1))+b'\0'*8)])
        with self.assertRaises(ValueError): relocs(data)
    def test_duplicate_rel_slots_are_refused(self):
        data,_=elf([TEXT,RELA,('.rel.plt',9,rel((0x2008,7),(0x2008,7)))])
        with self.assertRaises(ValueError): relocs(data)
    def test_rel_first_collision_with_rela_is_refused(self):
        data,_=elf([TEXT,('.rel.plt',9,rel((0x2000,7))),RELA])
        with self.assertRaises(ValueError): relocs(data)

class DynamicRelocationTableTest(unittest.TestCase):
    def test_nonalloc_debug_rela_is_ignored(self):
        data,_=elf([TEXT,RELA,('.rela.debug_info',4,rela((0x2000,8,0x3000)))])
        self.assertEqual(relocs(data),{0x2000:(8,0x3000)})
    def test_wrong_declared_entry_size_is_refused(self):
        data=bytearray(elf([TEXT,RELA])[0])
        shoff=struct.unpack_from('<Q',data,40)[0]
        struct.pack_into('<Q',data,shoff+2*64+56,32)
        with self.assertRaises(ValueError): relocs(bytes(data))


class DynamicSymbolSectionTest(unittest.TestCase):
    SYMS=('.dynsym',11,b'\0'*24*12)
    STRS=('.dynstr',3,b'\0'*0x93+b'bcmp\0')
    def dyn(self,data): return subject._dynamic_symbol_sections(data,elf_index.sections(data))
    def test_valid_dynsym_dynstr(self):
        data,_=elf([TEXT,RELA,self.SYMS,self.STRS])
        syms,strings=self.dyn(data)
        self.assertEqual((syms['name'],strings['name']),('.dynsym','.dynstr'))
        self.assertGreaterEqual(syms['size'],11*24+24)
    def test_duplicate_dynsym_is_refused(self):
        data,_=elf([TEXT,RELA,self.SYMS,self.SYMS,self.STRS])
        with self.assertRaises(ValueError): self.dyn(data)
    def test_progbits_dynsym_is_refused(self):
        data,_=elf([TEXT,RELA,('.dynsym',1,b'\0'*24*12),self.STRS])
        with self.assertRaises(ValueError): self.dyn(data)
    def test_wrong_dynsym_entry_size_is_refused(self):
        data=bytearray(elf([TEXT,RELA,self.SYMS,self.STRS])[0])
        shoff=struct.unpack_from('<Q',data,40)[0]
        struct.pack_into('<Q',data,shoff+3*64+56,32)
        with self.assertRaises(ValueError): self.dyn(bytes(data))
    def test_duplicate_dynstr_is_refused(self):
        data,_=elf([TEXT,RELA,self.SYMS,self.STRS,self.STRS])
        with self.assertRaises(ValueError): self.dyn(data)
    def test_missing_dynstr_is_refused(self):
        data,_=elf([TEXT,RELA,self.SYMS])
        with self.assertRaises(ValueError): self.dyn(data)

if __name__=='__main__': unittest.main()
