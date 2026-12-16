"""Fail-closed controls for abci_freeze_snapshot115 relocation lookup."""
import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import abci_freeze_snapshot115 as subject
import elf_index

def elf(sections):
    names=b'\0'; offsets={}
    for name,_t,_p in sections:
        if name not in offsets:
            offsets[name]=len(names); names+=name.encode()+b'\0'
    shstr=len(names); names+=b'.shstrtab\0'
    body=bytearray(b'\x7fELF\x02\x01'+b'\0'*58); rows=[(0,0,0,0,0)]; addrs={}
    for name,typ,payload in sections:
        off=len(body); body+=payload; addrs.setdefault(name,0x1000+off)
        rows.append((offsets[name],typ,0x1000+off,off,len(payload)))
    soff=len(body); body+=names; rows.append((shstr,3,0,soff,len(names)))
    shoff=len(body)
    for no,typ,addr,off,size in rows:
        body+=struct.pack('<IIQQQQIIQQ',no,typ,0,addr,off,size,0,0,1,0)
    struct.pack_into('<Q',body,40,shoff); struct.pack_into('<HHH',body,58,64,len(rows),len(rows)-1)
    return bytes(body),addrs

def rela(*e): return b''.join(struct.pack('<QQq',o,i,a) for o,i,a in e)
def rel(*e): return b''.join(struct.pack('<QQ',o,i) for o,i in e)

TEXT=('.text',1,b'\xc3')
RELA=('.rela.dyn',4,rela((0x2000,8,0x3000)))

def relocs(data):
    return subject.relative_relocations(data, elf_index.sections(data))

class RelaExactTest(unittest.TestCase):
    def test_valid_rela_dyn_is_read(self):
        data,_=elf([TEXT,RELA])
        rows=relocs(data)
        self.assertEqual(subject.one_relative(rows,0x2000)[2],0x3000)
    def test_distinct_rela_plt_slot_is_read(self):
        data,_=elf([TEXT,RELA,('.rela.plt',4,rela((0x2008,7,0)))])
        self.assertEqual(subject.one_relative(relocs(data),0x2000)[2],0x3000)
    def test_progbits_rela_dyn_is_refused(self):
        data,_=elf([TEXT,('.rela.dyn',1,rela((0x2000,8,0x3000)))])
        with self.assertRaises(ValueError): relocs(data)
    def test_rela_dyn_past_file_is_value_error(self):
        data,_=elf([TEXT,RELA])
        secs=elf_index.sections(data)
        for s in secs:
            if s['name']=='.rela.dyn': s['offset']=len(data)+24
        with self.assertRaises(ValueError):
            subject.relative_relocations(data,secs)
    def test_shadow_relative_in_rela_plt_is_refused(self):
        data,_=elf([TEXT,RELA,('.rela.plt',4,rela((0x2000,8,0x9999)))])
        with self.assertRaises(ValueError): relocs(data)
    def test_shadow_glob_dat_in_rela_plt_is_refused(self):
        data,_=elf([TEXT,RELA,('.rela.plt',4,rela((0x2000,6,0)))])
        with self.assertRaises(ValueError): relocs(data)
    def test_duplicate_rela_plt_name_is_refused(self):
        data,_=elf([TEXT,RELA,('.rela.plt',4,rela((0x2008,7,0))),
                    ('.rela.plt',4,rela((0x2010,7,0)))])
        with self.assertRaises(ValueError): relocs(data)
    def test_duplicate_rela_dyn_is_refused(self):
        data,_=elf([TEXT,RELA,('.rela.dyn',4,rela((0x2008,8,2)))])
        with self.assertRaises(ValueError): relocs(data)
    def test_truncated_rela_dyn_is_refused(self):
        data,_=elf([TEXT,('.rela.dyn',4,rela((0x2000,8,1))+b'\0'*8)])
        with self.assertRaises(ValueError): relocs(data)

    def test_shadow_jump_slot_in_rel_plt_is_refused(self):
        data,_=elf([TEXT,RELA,('.rel.plt',9,rel((0x2000,7)))])
        with self.assertRaises(ValueError): relocs(data)
    def test_distinct_rel_plt_slot_is_ignored(self):
        data,_=elf([TEXT,RELA,('.rel.plt',9,rel((0x2008,7)))])
        self.assertEqual(subject.one_relative(relocs(data),0x2000)[2],0x3000)
    def test_truncated_rel_table_is_refused(self):
        data,_=elf([TEXT,RELA,('.rel.plt',9,rel((0x2008,7))+b'\0'*8)])
        with self.assertRaises(ValueError): relocs(data)
    def test_shadow_name_rela_plt_is_refused(self):
        data,_=elf([TEXT,RELA,('.rela.plt',4,rela((0x2008,7,0))),
                    ('.rela.plt',1,rela((0x2010,7,0)))])
        with self.assertRaises(ValueError): relocs(data)
if __name__=='__main__': unittest.main()
