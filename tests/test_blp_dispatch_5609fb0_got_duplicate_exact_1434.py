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
    m=load("v5609fb0","research/work-items/RE-001-i3923-abci-blp-mode-dispatch-5609fb0/verify.py")
    dynstr=b"\0memcpy\0"
    rela=struct.pack("<QQq",m.MEMCPY_GOT_VA,(1<<32)|6,0)+struct.pack("<QQq",m.MEMCPY_GOT_VA,(1<<32)|8,0x1234)
    dynsym=b"\0"*24+struct.pack("<I",1)+b"\0"*20
    data=rela+dynsym+dynstr
    secs={".rela.dyn":{"offset":0,"size":len(rela)},".dynsym":{"offset":len(rela),"size":len(dynsym)},
          ".dynstr":{"offset":len(rela)+len(dynsym),"size":len(dynstr)}}
    raises(lambda: m.check_memcpy_got_witness(data,secs))
if __name__=="__main__":
    test_exact(); print("ok")
