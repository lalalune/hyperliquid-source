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
def test_exact():
    m=load("v2967","research/work-items/RE-001-i3922-u128-hex-seq-json-2967b00/verify.py")
    rela_refs, rel32 = m.find_rela_dyn_refs, m.find_rel32_sites
    m.find_rel32_sites=lambda *a: []
    m.find_rela_dyn_refs=lambda *a: []
    m.TARGET_FDE_IDX=1; m.CALLEE_SPECS=[]
    m.CALLER_FDE=(2,0x2000,0x2100,"caller"); m.TAIL_CALL_SITES=[0x2050]
    # direct/tail/rela: first two calls are find_rel32_sites (stubbed []), so patch check inputs via tail constant check is bypassed by making tail [] expected
    m.TAIL_CALL_SITES=[]
    fdes=[{"start":m.TARGET_VA,"end":1,"fde":1,"cie":1,"lsda":None},
          {"start":m.TARGET_VA,"end":m.TARGET_END,"fde":m.TARGET_FDE_VA,"cie":m.TARGET_CIE_VA,"lsda":None},
          {"start":0x2000,"end":0x2100,"fde":1,"cie":1,"lsda":None}]
    m.fde_extents=lambda data: (None,fdes,None)
    raises(lambda: m.check_provenance(b"",{}))
    raises(lambda: rela_refs(b"\0"*24,{".rela.dyn":{"offset":0,"size":25}},0x1000))
    raises(lambda: rel32(b"0123456789",{".text":{"address":0x1000,"offset":-5,"size":5}},0x1000,b"\xe8"))
if __name__=="__main__":
    test_exact(); print("ok")
