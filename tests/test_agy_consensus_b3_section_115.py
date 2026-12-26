"""Regression: consensus-b3 section_for_va must read the address key."""
import importlib.util, json
from pathlib import Path
import unittest
ROOT=Path(__file__).resolve().parents[1]
PKT=ROOT/"research/work-items/RE-008-node115-agy-consensus-b3"
spec=importlib.util.spec_from_file_location("b3_verify",PKT/"verify.py")
verify=importlib.util.module_from_spec(spec); spec.loader.exec_module(verify)
class FakeTarget:
    secs={".text":{"address":0x1000,"size":0x100},".rodata":{"address":0x2000,"size":0x80}}
class TestB3Section(unittest.TestCase):
    def test_section_for_va(self):
        self.assertEqual(verify.section_for_va(FakeTarget(),0x1010),".text")
        self.assertEqual(verify.section_for_va(FakeTarget(),0x2010),".rodata")
        self.assertEqual(verify.section_for_va(FakeTarget(),0x9999),"")
    def test_records_sections(self):
        doc=json.loads((PKT/"records.json").read_text())
        secs=[rel["section"] for rec in doc["records"] for rel in rec["relocations"]]
        self.assertEqual(secs,[".text"]*4)
if __name__=="__main__": unittest.main()
