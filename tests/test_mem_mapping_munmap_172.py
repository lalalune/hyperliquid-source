import importlib, importlib.util, os, sys
from pathlib import Path
def load(name):
    root = Path(__file__).resolve().parents[1]
    override = os.environ.get('MODULE_PATH')
    if override:
        sys.path.insert(0, str(Path(override).parent))
        spec = importlib.util.spec_from_file_location(name, override)
        mod = importlib.util.module_from_spec(spec); sys.modules[name] = mod
        spec.loader.exec_module(mod); return mod
    sys.path.insert(0, str(root/'tools'))
    return importlib.import_module(name)
import unittest

m=load('mem_mapping_destructor_d4f70_115')
import struct
class BadEnv:
    @property
    def munmap(self): raise RuntimeError("munmap boom")
class T(unittest.TestCase):
    def test_exploding_munmap_lookup_refuses(self):
        mem=struct.pack("<QQ",0x1000,0x2000)
        with self.assertRaises(ValueError): m.mem_mapping_release(mem,0,BadEnv())
    def test_well_formed_still_works(self):
        mem=struct.pack("<QQ",0x1000,0x2000); calls=[]
        class Env:
            def munmap(self,p,l): calls.append((p,l)); return 7
        self.assertEqual(m.mem_mapping_release(mem,0,Env()),7)
        self.assertEqual(calls,[(0x1000,0x2000)])
        self.assertEqual(m.mem_mapping_release(struct.pack("<QQ",0,0),0,BadEnv()),0)

if __name__=='__main__': unittest.main()
