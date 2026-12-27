import importlib.util, sys, types
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def load(name,rel):
    for mod,attrs in [("byte_progress",{"compare":lambda *a: {}}),("elf_index",{"sections":lambda b: []}),("fde_extents",{"fde_extents":lambda b: (None,[],None)})]:
        m=types.ModuleType(mod)
        for k,v in attrs.items(): setattr(m,k,v)
        sys.modules[mod]=m
    spec=importlib.util.spec_from_file_location(name,ROOT/rel)
    m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m
def raises(fn):
    try: fn()
    except ValueError: return
    raise AssertionError("accepted")
import struct
def test_exact():
    m=load("v3c31160","research/work-items/RE-010-node115-advt-default-ctor-3c31160/verify.py")
    data=struct.pack("<QQq",0x64e27c8,8,0x1111)+struct.pack("<QQq",0x64e27c8,8,m.TARGET_VA)
    raises(lambda: m.find_rela_dyn_map(data,{".rela.dyn":{"offset":0,"size":len(data)}}))
    raises(lambda: m.find_rela_dyn_map(b"\0"*24,{".rela.dyn":{"offset":0,"size":25}}))
    raises(lambda: m.find_got_call_sites(b"0123456789",{".text":{"address":0x1000,"offset":-5,"size":5}},0x2000))
if __name__=="__main__":
    test_exact(); print("ok")
