"""Fail-closed section readers for input_writers_static."""
import sys, unittest
from pathlib import Path
from unittest import mock
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import input_writers_static as subject
DATA=bytes(range(256))*4
def row(name='.text',typ=1,flags=6,addr=0x4000,off=0,size=64):
    return {'name':name,'type':typ,'flags':flags,'address':addr,'offset':off,'size':size}
def read(rows,va=0x4000,size=4):
    with mock.patch.object(subject,'sections',return_value=rows):
        return subject.read(va,DATA,size)
class InputWritersSectionExactTests(unittest.TestCase):
    def test_valid_read(self):
        self.assertEqual(read([row()]),(0,DATA[:4]))
    def test_valid_read_to_section_end(self):
        with mock.patch.object(subject,'sections',return_value=[row()]):
            self.assertEqual(subject.read(0x403c,DATA),(60,DATA[60:64]))
    def test_non_alloc_overlap_ignored(self):
        rows=[row('.debug_info',1,0,0x4000,128,64),row()]
        self.assertEqual(read(rows),(0,DATA[:4]))
    def test_non_alloc_only_refused(self):
        with self.assertRaises(ValueError): read([row('.debug_info',1,0)])
    def test_nobits_only_refused(self):
        with self.assertRaises(ValueError): read([row('.bss',8,3)])
    def test_duplicate_alloc_mapping_refused(self):
        with self.assertRaises(ValueError): read([row(),row('.text2',1,6,0x4000,128,64)])
    def test_span_past_section_end_refused(self):
        with self.assertRaises(ValueError): read([row()],0x403e,4)
    def test_truncated_section_refused(self):
        with self.assertRaises(ValueError): read([row(size=2000)])
    def test_malformed_row_refused(self):
        bad=row(); bad['flags']='6'
        with self.assertRaises(ValueError): read([bad,row()])
    def test_bool_span_refused(self):
        with self.assertRaises(ValueError): read([row()],True,4)
    def test_negative_size_refused(self):
        with self.assertRaises(ValueError): read([row()],0x4000,-1)
    def test_exact_text_section(self):
        with mock.patch.object(subject,'sections',return_value=[row()]):
            sec=subject._exact_section(DATA,subject.sections(DATA),'.text',1,0x6)
        self.assertEqual(sec['name'],'.text')
    def test_duplicate_text_refused(self):
        with self.assertRaises(ValueError):
            subject._exact_section(DATA,[row(),row()],'.text',1,0x6)
    def test_text_wrong_flags_refused(self):
        with self.assertRaises(ValueError):
            subject._exact_section(DATA,[row(flags=2)],'.text',1,0x6)
    def test_text_negative_size_refused(self):
        with self.assertRaises(ValueError):
            subject._exact_section(DATA,[row(size=-1)],'.text',1,0x6)
    def test_text_truncated_refused(self):
        with self.assertRaises(ValueError):
            subject._exact_section(DATA,[row(size=2000)],'.text',1,0x6)
if __name__=='__main__': unittest.main()
