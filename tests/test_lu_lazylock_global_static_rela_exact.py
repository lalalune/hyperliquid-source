"""Fail-closed controls for lu_lazylock_global_static section/relocation lookups."""
import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import lu_lazylock_global_static as subject

def elf(sections):
    names=b'\0'; offsets={}
    for sec in sections:
        name=sec[0]
        if name not in offsets:
            offsets[name]=len(names); names+=name.encode()+b'\0'
    shstr=len(names); names+=b'.shstrtab\0'
    body=bytearray(b'\x7fELF\x02\x01'+b'\0'*58); rows=[(0,0,0,0,0,'',0)]
    for sec in sections:
        name,typ,payload=sec[:3]
        flags=sec[3] if len(sec)>3 else None
        addr=sec[4] if len(sec)>4 else None
        if flags is None:
            flags=0 if name.startswith(('.rela.debug','.rel.debug')) else 2 if typ in (4,9,11) or name=='.dynstr' else 6 if typ==1 else 0
        off=len(body); body+=payload
        rows.append((offsets[name],typ,0x1000+off if addr is None else addr,off,len(payload),name,flags))
    soff=len(body); body+=names; rows.append((shstr,3,0,soff,len(names),'.shstrtab',0))
    shoff=len(body)
    for no,typ,addr,off,size,sname,flags in rows:
        body+=struct.pack('<IIQQQQIIQQ',no,typ,flags,addr,off,size,0,0,1,24 if typ==4 else 16 if typ==9 else 24 if typ==11 else 0)
    struct.pack_into('<Q',body,40,shoff); struct.pack_into('<HHH',body,58,64,len(rows),len(rows)-1)
    return bytes(body)

def rela(*e): return b''.join(struct.pack('<QQq',o,i,a) for o,i,a in e)
def rel(*e): return b''.join(struct.pack('<QQ',o,i) for o,i in e)
TEXT=('.text',1,b'\xc3')
DYNSYM=('.dynsym',11,b'\0'*24+struct.pack('<I',1)+b'\0'*20)
DYNSTR=('.dynstr',3,b'\0foo\0')
EXTRA=[DYNSYM,DYNSTR]
RELA=('.rela.dyn',4,rela((0x2000,8,0x3000),(0x2008,(1<<32)|6,0)))
EXPECTED={0x2000:('RELATIVE',0x3000),0x2008:('GLOB_DAT','foo')}

class RelaExactTest(unittest.TestCase):
    def test_valid_rela_dyn_is_read(self):
        self.assertEqual(subject.relocations(elf([TEXT,RELA]+EXTRA)),EXPECTED)
    def test_distinct_rela_plt_jump_slot_is_read(self):
        out=subject.relocations(elf([TEXT,RELA,('.rela.plt',4,rela((0x2010,(1<<32)|7,0)))]+EXTRA))
        self.assertEqual(out[0x2010],('JUMP_SLOT','foo'))
    def test_distinct_rel_plt_jump_slot_is_not_entered(self):
        out=subject.relocations(elf([TEXT,RELA,('.rel.plt',9,rel((0x2010,7)))]+EXTRA))
        self.assertEqual(out,EXPECTED)
    def test_progbits_shadow_rela_dyn_is_refused(self):
        with self.assertRaises(ValueError):
            subject.relocations(elf([TEXT,RELA,('.rela.dyn',1,rela((0x2010,8,2)))]+EXTRA))
    def test_duplicate_rela_section_is_refused(self):
        with self.assertRaises(ValueError):
            subject.relocations(elf([TEXT,RELA,('.rela.dyn',4,rela((0x2010,8,2)))]+EXTRA))
    def test_duplicate_slot_is_refused(self):
        with self.assertRaises(ValueError):
            subject.relocations(elf([TEXT,('.rela.dyn',4,rela((0x2000,8,1),(0x2000,8,2)))]+EXTRA))
    def test_shadow_slot_in_rela_plt_is_refused(self):
        with self.assertRaises(ValueError):
            subject.relocations(elf([TEXT,RELA,('.rela.plt',4,rela((0x2000,6,0)))]+EXTRA))
    def test_shadow_slot_in_rel_plt_is_refused(self):
        with self.assertRaises(ValueError):
            subject.relocations(elf([TEXT,RELA,('.rel.plt',9,rel((0x2000,7)))]+EXTRA))
    def test_rel_relative_is_refused(self):
        with self.assertRaises(ValueError):
            subject.relocations(elf([TEXT,RELA,('.rel.dyn',9,rel((0x2010,8)))]+EXTRA))
    def test_truncated_rel_is_refused(self):
        with self.assertRaises(ValueError):
            subject.relocations(elf([TEXT,RELA,('.rel.plt',9,rel((0x2010,7))+b'\0'*8)]+EXTRA))
    def test_relative_with_symbol_index_is_refused(self):
        with self.assertRaises(ValueError):
            subject.relocations(elf([TEXT,('.rela.dyn',4,rela((0x2000,(1<<32)|8,0x3000)))]+EXTRA))
    def test_negative_addend_is_refused(self):
        with self.assertRaises(ValueError):
            subject.relocations(elf([TEXT,('.rela.dyn',4,rela((0x2000,8,-1)))]+EXTRA))
    def test_duplicate_rel_slots_are_refused(self):
        with self.assertRaises(ValueError):
            subject.relocations(elf([TEXT,RELA,('.rel.plt',9,rel((0x2010,7),(0x2010,7)))]+EXTRA))
    def test_nonalloc_debug_rela_is_ignored(self):
        out=subject.relocations(elf([TEXT,RELA,('.rela.debug_info',4,rela((0x2000,8,0x3000)))]+EXTRA))
        self.assertEqual(out,EXPECTED)

class SectionExactTest(unittest.TestCase):
    def test_duplicate_text_refused(self):
        with self.assertRaises(ValueError):
            subject._text_section(elf([TEXT,('.text',1,b'\x90'),RELA]+EXTRA))
    def test_nonexec_text_refused(self):
        with self.assertRaises(ValueError):
            subject._text_section(elf([('.text',1,b'\xc3',2),RELA]+EXTRA))
    def test_valid_text(self):
        self.assertEqual(subject._text_section(elf([TEXT,RELA]+EXTRA))['name'],'.text')
    def test_duplicate_dynsym_refused(self):
        with self.assertRaises(ValueError):
            subject.dynsym_name(elf([TEXT,RELA,DYNSYM,DYNSYM,DYNSTR]),1)
    def test_dynsym_index_out_of_range_refused(self):
        with self.assertRaises(ValueError):
            subject.dynsym_name(elf([TEXT,RELA]+EXTRA),99)
    def test_dynsym_name_offset_out_of_range_refused(self):
        bad=('.dynsym',11,b'\0'*24+struct.pack('<I',999)+b'\0'*20)
        with self.assertRaises(ValueError):
            subject.dynsym_name(elf([TEXT,RELA,bad,DYNSTR]),1)
    def test_read_nonalloc_only_refused(self):
        data=elf([TEXT,RELA,('.data',1,b'\x01\x02\x03\x04',0,0x5000)]+EXTRA)
        with self.assertRaises(ValueError): subject.read(data,0x5000,4)
    def test_read_overlapping_alloc_refused(self):
        data=elf([TEXT,RELA,('.data',1,b'\x01\x02\x03\x04',3,0x5000),
                  ('.rodata',1,b'\x05\x06\x07\x08',2,0x5000)]+EXTRA)
        with self.assertRaises(ValueError): subject.read(data,0x5000,4)

if __name__=='__main__': unittest.main()
