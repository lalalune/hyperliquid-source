"""Fail-closed FDE uniqueness for fee_schedule_finite_static."""
import sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import fee_schedule_finite_static as subject
SPAN=(0x1000,0x1100); ROW={'start':0x1000,'end':0x1100,'fde':0x2000,'cie':0x2100}
class UniqueFdeTests(unittest.TestCase):
    def test_valid_single_match(self):
        fs=[{'start':0x900,'end':0x1000},dict(ROW)]
        self.assertIs(subject._unique_fde(fs,SPAN,'callee'),fs[1])
    def test_missing_refused(self):
        with self.assertRaises(Exception): subject._unique_fde([],SPAN,'callee')
    def test_duplicate_refused(self):
        with self.assertRaises(Exception): subject._unique_fde([dict(ROW),dict(ROW)],SPAN,'callee')
    def test_duplicate_with_different_frame_refused(self):
        with self.assertRaises(Exception): subject._unique_fde([dict(ROW),dict(ROW,fde=0x3000)],SPAN,'callee')
    def test_malformed_missing_refused(self):
        with self.assertRaises(Exception): subject._unique_fde([{'end':0x1100},dict(ROW)],SPAN,'callee')
    def test_malformed_bool_refused(self):
        with self.assertRaises(Exception): subject._unique_fde([{'start':True,'end':0x1100},dict(ROW)],SPAN,'callee')
    def test_malformed_string_refused(self):
        with self.assertRaises(Exception): subject._unique_fde([{'start':'4096','end':0x1100},dict(ROW)],SPAN,'callee')
    def test_malformed_none_end_refused(self):
        with self.assertRaises(Exception): subject._unique_fde([dict(ROW),dict(ROW,end=None)],SPAN,'callee')
if __name__=='__main__': unittest.main()
