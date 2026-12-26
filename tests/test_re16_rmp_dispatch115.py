#!/usr/bin/env python3
import importlib.util, os, sys, types, unittest
ROOT=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# The tool imports its sibling emulator module; stub only the names it
# reads at import time so the pure model helpers can be exercised.
_base=types.ModuleType("re16_state_materialize115")
_base.STACK_TOP=0x800000; _base.SHA256="stub"; _base.M64=(1<<64)-1
_base.decode=lambda code,va: None
sys.modules.setdefault("re16_state_materialize115",_base)
_spec=importlib.util.spec_from_file_location("re16_rmp_dispatch115", os.path.join(ROOT,"tools","re16_rmp_dispatch115.py"))
mod=importlib.util.module_from_spec(_spec); _spec.loader.exec_module(mod)
class BeTest(unittest.TestCase):
    def test_in_bounds_unchanged(self):
        self.assertEqual(mod.be(b"\x01\x02\x03",0,2),0x0102)
        self.assertEqual(mod.be(b"\x01\x02\x03",3,0),0)
    def test_overrun_rejected(self):
        for off,w in ((0,4),(5,2),(-1,1),(0,-1),(2,2)):
            with self.subTest(off=off,w=w), self.assertRaises(ValueError):
                mod.be(b"\x01\x02",off,w)
class TagDomainTest(unittest.TestCase):
    def test_out_of_byte_tag_is_tool_error(self):
        for tag in (256,300,-1):
            with self.subTest(tag=tag), self.assertRaises(mod.ToolError):
                mod.model(tag,0,b"",[0]*256)
    def test_short_table_rejected(self):
        with self.assertRaises(ValueError):
            mod.model(0xC0,0,b"",[0]*16)
    def test_in_domain_unchanged(self):
        self.assertEqual(mod.model(1,0,b"",[0]*256)[0],"ret")
if __name__=="__main__": unittest.main()
