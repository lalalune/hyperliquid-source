"""Fail-closed controls for tag3_supply_static section/relocation lookups."""
import struct, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import tag3_supply_static as subject

def elf(sections):
    names=b'\0'; offsets={}
    for sec in sections:
        if sec[0] not in offsets:
            offsets[sec[0]]=len(names); names+=sec[0].encode()+b'\0'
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
        body+=struct.pack('<IIQQQQIIQQ',no,typ,flags,addr,off,size,0,0,1,24 if typ==4 else 16 if typ==9 else 0)
    struct.pack_into('<Q',body,40,shoff); struct.pack_into('<HHH',body,58,64,len(rows),len(rows)-1)
    return bytes(body)

def rela(*e): return b''.join(struct.pack('<QQq',o,i,a) for o,i,a in e)
def rel(*e): return b''.join(struct.pack('<QQ',o,i) for o,i in e)
TEXT=('.text',1,b'\xc3')
START=next(iter(subject.ALL_BODIES.values()))[0]
RELA=('.rela.dyn',4,rela((0x2000,8,START),(0x2008,(1<<32)|6,0)))

class RelaExactTest(unittest.TestCase):
    def test_valid_rela_dyn_and_plt_are_read(self):
        out=subject.parse_rela(elf([TEXT,RELA,('.rela.plt',4,rela((0x2010,(1<<32)|7,0)))]))
        self.assertEqual([(o,t) for o,t,a,f in out],[(0x2000,8),(0x2008,6),(0x2010,7)])
        self.assertEqual(len(subject.rela_hits(elf([TEXT,RELA]))),1)
    def test_distinct_rel_plt_jump_slot_is_not_entered(self):
        out=subject.parse_rela(elf([TEXT,RELA,('.rel.plt',9,rel((0x2010,7)))]))
        self.assertEqual(len(out),2)
    def test_progbits_shadow_rela_dyn_is_refused(self):
        with self.assertRaises(ValueError):
            subject.parse_rela(elf([TEXT,RELA,('.rela.dyn',1,rela((0x2010,8,2)))]))
    def test_duplicate_rela_section_is_refused(self):
        with self.assertRaises(ValueError):
            subject.parse_rela(elf([TEXT,RELA,('.rela.dyn',4,rela((0x2010,8,2)))]))
    def test_nonalloc_rela_dyn_is_refused(self):
        with self.assertRaises(ValueError):
            subject.parse_rela(elf([TEXT,('.rela.dyn',4,rela((0x2000,8,START)),0)]))
    def test_duplicate_slot_is_refused(self):
        with self.assertRaises(ValueError):
            subject.parse_rela(elf([TEXT,('.rela.dyn',4,rela((0x2000,8,1),(0x2000,8,2)))]))
    def test_shadow_slot_in_rela_plt_is_refused(self):
        with self.assertRaises(ValueError):
            subject.parse_rela(elf([TEXT,RELA,('.rela.plt',4,rela((0x2000,6,0)))]))
    def test_shadow_slot_in_rel_plt_is_refused(self):
        with self.assertRaises(ValueError):
            subject.parse_rela(elf([TEXT,RELA,('.rel.plt',9,rel((0x2000,7)))]))
    def test_rel_relative_is_refused(self):
        with self.assertRaises(ValueError):
            subject.parse_rela(elf([TEXT,RELA,('.rel.dyn',9,rel((0x2010,8)))]))
    def test_truncated_rel_is_refused(self):
        with self.assertRaises(ValueError):
            subject.parse_rela(elf([TEXT,RELA,('.rel.plt',9,rel((0x2010,7))+b'\0'*8)]))
    def test_truncated_rela_is_refused(self):
        with self.assertRaises(ValueError):
            subject.parse_rela(elf([TEXT,('.rela.dyn',4,rela((0x2000,8,1))+b'\0'*8)]))
    def test_relative_with_symbol_index_is_refused(self):
        with self.assertRaises(ValueError):
            subject.parse_rela(elf([TEXT,('.rela.dyn',4,rela((0x2000,(1<<32)|8,START)))]))
    def test_negative_addend_is_refused(self):
        with self.assertRaises(ValueError):
            subject.parse_rela(elf([TEXT,('.rela.dyn',4,rela((0x2000,8,-1)))]))
    def test_duplicate_rel_slots_are_refused(self):
        with self.assertRaises(ValueError):
            subject.parse_rela(elf([TEXT,RELA,('.rel.plt',9,rel((0x2010,7),(0x2010,7)))]))
    def test_nonalloc_debug_rela_is_ignored(self):
        out=subject.parse_rela(elf([TEXT,RELA,('.rela.debug_info',4,rela((0x2000,8,START)))]))
        self.assertEqual(len(out),2)

class SectionExactTest(unittest.TestCase):
    def test_duplicate_text_refused(self):
        with self.assertRaises(ValueError):
            subject._text_section(elf([TEXT,('.text',1,b'\x90'),RELA]))
    def test_nonexec_text_refused(self):
        with self.assertRaises(ValueError):
            subject._text_section(elf([('.text',1,b'\xc3',2),RELA]))
    def test_valid_text(self):
        self.assertEqual(subject._text_section(elf([TEXT,RELA]))['name'],'.text')
    def test_read_valid(self):
        data=elf([TEXT,('.data',1,b'\x01\x02\x03\x04',3,0x5000),RELA])
        self.assertEqual(subject.read(data,0x5000,4),b'\x01\x02\x03\x04')
    def test_read_nonalloc_only_refused(self):
        data=elf([TEXT,RELA,('.data',1,b'\x01\x02\x03\x04',0,0x5000)])
        with self.assertRaises((KeyError,ValueError)): subject.read(data,0x5000,4)
    def test_read_overlapping_alloc_refused(self):
        data=elf([TEXT,RELA,('.data',1,b'\x01\x02\x03\x04',3,0x5000),
                  ('.rodata',1,b'\x05\x06\x07\x08',2,0x5000)])
        with self.assertRaises((KeyError,ValueError)): subject.read(data,0x5000,4)
    def test_read_spanning_section_end_refused(self):
        data=elf([TEXT,('.data',1,b'\x01\x02\x03\x04',3,0x5000),RELA])
        with self.assertRaises((KeyError,ValueError)): subject.read(data,0x5002,4)
    def test_read_nobits_refused(self):
        data=elf([TEXT,('.bss',8,b'\0'*4,3,0x5000),RELA])
        with self.assertRaises((KeyError,ValueError)): subject.read(data,0x5000,4)

    def test_read_negative_size_refused(self):
        data=elf([TEXT,('.data',1,b'\x01\x02\x03\x04',3,0x5000),RELA])
        with self.assertRaises(ValueError): subject.read(data,0x5002,-1)
    def test_read_zero_size_at_section_end_allowed(self):
        data=elf([TEXT,('.data',1,b'\x01\x02\x03\x04',3,0x5000),RELA])
        self.assertEqual(subject.read(data,0x5004,0),b'')
    def test_read_zero_size_outside_section_refused(self):
        data=elf([TEXT,('.data',1,b'\x01\x02\x03\x04',3,0x5000),RELA])
        with self.assertRaises((KeyError,ValueError)): subject.read(data,0x6000,0)

if __name__=='__main__': unittest.main()
