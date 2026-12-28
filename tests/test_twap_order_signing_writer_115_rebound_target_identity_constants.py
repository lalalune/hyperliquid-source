import importlib.util, os, sys, types, unittest
# stubs for sibling modules not shipped with the candidate
_reg=types.ModuleType("registry_create_115")
class _PE:
    def __init__(self,pattern,sub_patterns=None,flag=0): self.pattern=pattern
    def matches(self,name): return name==self.pattern
_reg.PatternEntry=_PE; sys.modules.setdefault("registry_create_115",_reg)
for _n,_attrs in [("elf_index",{"sections":lambda data:[]}),("fde_extents",{"eh_frame_records":lambda data,sec:(None,[])})]:
    _m=types.ModuleType(_n)
    for k,v in _attrs.items(): setattr(_m,k,v)
    sys.modules.setdefault(_n,_m)
_spec=importlib.util.spec_from_file_location("tool",str(__import__("pathlib").Path(__file__).resolve().parents[1]/"tools"/"twap_order_signing_writer_115.py"))
tool=importlib.util.module_from_spec(_spec); _spec.loader.exec_module(tool)

import hashlib
class T(unittest.TestCase):
    def test_defect_rebound_identity_constants(self):
        tool.TARGET_SIZE=0
        tool.TARGET_SHA256=hashlib.sha256(b"").hexdigest()
        with self.assertRaises(tool.EvidenceError) as cm:
            tool.verify(b"")
        self.assertIn("target size",str(cm.exception))
    def test_control_wrong_size_refused(self):
        tool.require(True,"ok")
        with self.assertRaises(tool.EvidenceError) as cm:
            tool.verify(b"123")
        self.assertIn("target size",str(cm.exception))

if __name__=="__main__": unittest.main()
