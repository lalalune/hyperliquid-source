"""Regression: l1-shared relocation w2 controls must call the window auditor."""
import importlib.util
from pathlib import Path
import unittest
ROOT=Path(__file__).resolve().parents[1]
PKT=ROOT/"research/work-items/RE-001-node115-agy-l1-shared-relocation-fields-w2"
spec=importlib.util.spec_from_file_location("l1_shared_w2_verify",PKT/"verify.py")
verify=importlib.util.module_from_spec(spec); spec.loader.exec_module(verify)
class TestAuditWindow(unittest.TestCase):
    def test_non_reloc_flip_and_truncation_rejected(self):
        placed,fields,relax=verify.audit_window(None,0x1000,b"\x90\xc3",b"\x90\xc3",[])
        self.assertEqual(placed,b"\x90\xc3")
        with self.assertRaises(SystemExit):
            verify.audit_window(None,0x1000,b"\x91\xc3",b"\x90\xc3",[])
        with self.assertRaises(SystemExit):
            verify.audit_window(None,0x1000,b"\x90",b"\x90\xc3",[])
if __name__=="__main__": unittest.main()
