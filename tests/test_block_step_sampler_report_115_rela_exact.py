"""Fail-closed controls for block_step_sampler_report_115 section lookups."""
import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import block_step_sampler_report_115 as subject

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
TEXT=('.text',1,b'\xe8\x00\x00\x00\x00\xc3'); PLT=('.plt',1,b'\xff\x25\x00\x00\x00\x00')
RELA=('.rela.dyn',4,rela((0x2000,8,0x3000)))

class ReportRelaExactTest(unittest.TestCase):
    def test_valid_sections_are_read(self):
        data,addrs=elf([TEXT,PLT,RELA])
        self.assertEqual(subject.relative_relocations(data),{0x2000:0x3000})
        self.assertEqual(subject.direct_calls(data,addrs['.text']+5),[addrs['.text']])
        census=subject.call_census(data,[{'start':addrs['.text']+5}],addrs['.text'],addrs['.text']+6)
        self.assertEqual(census,[(addrs['.text'],addrs['.text']+5)])
    def test_distinct_rela_sections_are_read(self):
        data,_=elf([TEXT,PLT,RELA,('.rela.plt',4,rela((0x2008,7,0)))])
        self.assertEqual(subject.relative_relocations(data),{0x2000:0x3000})
    def test_duplicate_text_is_refused(self):
        data,_=elf([TEXT,('.text',1,b'\xc3'),PLT,RELA])
        with self.assertRaises(ValueError): subject.direct_calls(data,0)
    def test_nobits_text_is_refused(self):
        data,_=elf([('.text',8,b'\xc3'),PLT,RELA])
        with self.assertRaises(ValueError): subject.direct_calls(data,0)
    def test_missing_text_is_value_error(self):
        data,_=elf([PLT,RELA])
        with self.assertRaises(ValueError): subject.direct_calls(data,0)
    def test_duplicate_plt_is_refused(self):
        data,addrs=elf([TEXT,PLT,('.plt',1,b'\xc3'),RELA])
        with self.assertRaises(ValueError): subject.call_census(data,[],addrs['.text'],addrs['.text']+6)
    def test_nobits_plt_is_refused(self):
        data,addrs=elf([TEXT,('.plt',8,b'\xc3'),RELA])
        with self.assertRaises(ValueError): subject.call_census(data,[],addrs['.text'],addrs['.text']+6)
    def test_missing_plt_is_value_error(self):
        data,addrs=elf([TEXT,RELA])
        with self.assertRaises(ValueError): subject.call_census(data,[],addrs['.text'],addrs['.text']+6)
    def test_duplicate_rela_section_is_refused(self):
        data,_=elf([TEXT,PLT,RELA,('.rela.dyn',4,rela((0x2008,8,2)))])
        with self.assertRaises(ValueError): subject.relative_relocations(data)
    def test_duplicate_relative_slot_is_refused(self):
        data,_=elf([TEXT,PLT,('.rela.dyn',4,rela((0x2000,8,1),(0x2000,8,2)))])
        with self.assertRaises(ValueError): subject.relative_relocations(data)
    def test_relative_then_glob_dat_slot_is_refused(self):
        data,_=elf([TEXT,PLT,('.rela.dyn',4,rela((0x2000,8,0x3000),(0x2000,6,0)))])
        with self.assertRaises(ValueError): subject.relative_relocations(data)
    def test_glob_dat_then_relative_slot_is_refused(self):
        data,_=elf([TEXT,PLT,('.rela.dyn',4,rela((0x2000,6,0),(0x2000,8,0x3000)))])
        with self.assertRaises(ValueError): subject.relative_relocations(data)
    def test_relative_with_symbol_index_is_refused(self):
        data,_=elf([TEXT,PLT,('.rela.dyn',4,rela((0x2000,(7<<32)|8,0x3000)))])
        with self.assertRaises(ValueError): subject.relative_relocations(data)
    def test_truncated_rela_is_refused(self):
        data,_=elf([TEXT,PLT,('.rela.dyn',4,rela((0x2000,8,1))+b'\0'*8)])
        with self.assertRaises(ValueError): subject.relative_relocations(data)
if __name__=='__main__': unittest.main()
