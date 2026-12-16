"""Fail-closed controls for abci_entry_checkpoint115 section/FDE lookups.

named_section() accepted a section of the wrong ELF type (a PROGBITS
.rela.dyn, a non-DYNSYM .dynsym), check_historical() read a truncated
RELA table, verify_location() took the first source_location_path
relocation, and generate() took the first runtime FDE.
"""
import struct, sys, tempfile, unittest
from pathlib import Path
from unittest import mock
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import abci_entry_checkpoint115 as subject

def sec(name,typ):
    return {'name':name,'type':typ,'flags':0,'address':0x1000,'offset':0,'size':24}

class AbciExactTest(unittest.TestCase):
    def test_valid_section_types_are_read(self):
        for name,typ in [('.rela.dyn',4),('.dynsym',11),('.dynstr',3),('.gcc_except_table',1)]:
            self.assertEqual(subject.named_section([sec(name,typ)],name)['type'],typ)
    def test_wrong_type_rela_is_refused(self):
        with self.assertRaises(ValueError): subject.named_section([sec('.rela.dyn',1)],'.rela.dyn')
    def test_wrong_type_dynsym_is_refused(self):
        with self.assertRaises(ValueError): subject.named_section([sec('.dynsym',1)],'.dynsym')
    def test_wrong_type_dynstr_is_refused(self):
        with self.assertRaises(ValueError): subject.named_section([sec('.dynstr',1)],'.dynstr')
    def test_wrong_type_except_table_is_refused(self):
        with self.assertRaises(ValueError): subject.named_section([sec('.gcc_except_table',3)],'.gcc_except_table')
    def test_duplicate_section_is_refused(self):
        with self.assertRaises(ValueError): subject.named_section([sec('.rela.dyn',4),sec('.rela.dyn',4)],'.rela.dyn')
    def test_historical_truncated_rela_is_refused(self):
        rec=struct.pack('<QQq',0x56dfbf8,8,0x1dd8eb)
        data=rec+b'\0'*8+struct.pack('<Qq',8,0x3273810)+b'\0'*64
        secs=[{'name':'.rela.dyn','type':4,'flags':0,'address':0,'offset':0,'size':len(rec)+8}]
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(data); path=Path(f.name)
        with mock.patch.object(subject,'authenticate',return_value='x'), \
             mock.patch.object(subject,'sections',return_value=secs):
            with self.assertRaisesRegex(ValueError,'invalid relocation table length'):
                subject.check_historical(path)
    def test_duplicate_source_location_relocation_is_refused(self):
        record=struct.pack('<QQII',0,20,123,37)
        def fake_read(data,secs,va,size,executable=False):
            return record[:size] if va==0x64767a8 else b'l1/src/abci/state.rs'[:size]
        relocs=[{'label':'source_location_path','addend':'0x1000'},
                {'label':'source_location_path','addend':'0x2000'}]
        with mock.patch.object(subject,'read_va',side_effect=fake_read):
            with self.assertRaises(ValueError): subject.verify_location(b'',[],relocs)
    def test_single_source_location_relocation_is_read(self):
        record=struct.pack('<QQII',0,20,123,37)
        def fake_read(data,secs,va,size,executable=False):
            return record[:size] if va==0x64767a8 else b'l1/src/abci/state.rs'[:size]
        relocs=[{'label':'source_location_path','addend':'0x1000'}]
        with mock.patch.object(subject,'read_va',side_effect=fake_read), \
             mock.patch.object(subject,'file_offset',return_value=0):
            self.assertEqual(subject.verify_location(b'',[],relocs)['line'],123)
    def test_duplicate_runtime_fde_is_refused(self):
        fde={'start':0x5c99970,'end':0x5c99a00,'lsda':1}
        patches={
         'authenticate':lambda data,expected=None:'x',
         'unwind_index':lambda data:([],[]),
         'eh_frame_records':lambda data,secs:(None,[fde,dict(fde)]),
         'verify_windows':lambda data,secs:[],
         'read_relocations':lambda data,secs:[],
         'dynamic_symbol':lambda data,secs,i:'__libc_start_main',
         'extract_edges':lambda data,secs:[],
         'extract_fields':lambda data,secs:({},[]),
         'projection':lambda fields:[],
         'selected_fdes':lambda data,secs,table,fdes:[],
        }
        with mock.patch.multiple(subject,**patches):
            with self.assertRaisesRegex(ValueError,'runtime FDE'):
                subject.generate(b'\0'*64)
if __name__=='__main__': unittest.main()
