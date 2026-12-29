#!/usr/bin/env python3
"""MIT. Offline #115 ownership evidence. No captured code is executed."""
import argparse, bisect, collections, hashlib, json, platform, re, struct, sys
from pathlib import Path
import capstone
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "tools"))
from x86_115 import load_image
from fde_extents import eh_frame_records
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
MAIN, TWIN = 0x55b2720, 0x55aca20
md = Cs(CS_ARCH_X86, CS_MODE_64); md.detail = True
im = load_image(); rel = im.relative()
_, all_fdes = eh_frame_records(im.blob, im.sections)
def read(a,n):
    o=im.offset(a); return im.blob[o:o+n]
def decode(a):
    s,e=im.exact_fde(a); ins=list(md.disasm(read(s,e-s),s))
    assert sum(i.size for i in ins)==e-s
    return ins
def raw(i):
    return {"va":hex(i.address),"bytes":i.bytes.hex(),"asm":i.mnemonic+" "+i.op_str}
def rip(i):
    return [i.address+i.size+o.mem.disp for o in i.operands if o.type==X86_OP_MEM and o.mem.base==X86_REG_RIP]
def facts(a):
    ins=decode(a); s,e=im.exact_fde(a); calls=[]; locs=[]; refs=[]
    for i in ins:
        if i.mnemonic=="call":
            row=raw(i); op=i.operands[0]
            row["kind"]="direct" if op.type==X86_OP_IMM else ("rip_indirect" if rip(i) else "register_indirect")
            if op.type==X86_OP_IMM: row["target"]=hex(op.imm)
            elif rip(i):
                slot=rip(i)[0]; row["slot"]=hex(slot)
                if slot in rel: row["target"]=hex(rel[slot])
            calls.append(row)
        for slot in rip(i):
            if slot in rel:
                try:
                    p,l,c=im.location(slot,rel)
                    if len(p)<400 and p.endswith(".rs"):
                        locs.append(dict(raw(i),descriptor=hex(slot),descriptor_bytes=read(slot,24).hex(),path_pointer=hex(rel[slot]),path=p,line=l,column=c))
                except (ValueError,UnicodeError,KeyError,struct.error): pass
            if i.mnemonic=="lea":
                try:
                    b=read(slot,80); printable=bytes(re.match(rb"[ -~]*",b)[0])
                    if len(printable)>=12: refs.append(dict(raw(i),target=hex(slot),prefix=printable.decode()))
                except Exception: pass
    return {"start":hex(s),"end":hex(e),"size":e-s,"file_offset":hex(im.offset(s)),"sha256":hashlib.sha256(read(s,e-s)).hexdigest(),"fde_records":[r for r in all_fdes if r["start"]==s],"instructions":len(ins),"calls":calls,"locations":locs,"ascii_prefix_refs":refs}
# E8/E9 candidates across .text, validated by decoding from containing FDE start.
base, text=im.text_bytes(); targets={MAIN,TWIN,0x52563e0,0x55b8420}; candidates=[]; cache={}
for match in re.finditer(rb"[\xe8\xe9]",text):
    off=match.start()
    if off+5>len(text): continue
    dest=base+off+5+struct.unpack_from("<i",text,off+1)[0]
    if dest not in targets: continue
    at=base+off
    try: owner,_=im.fde(at)
    except Exception: continue
    if owner not in cache: cache[owner]={i.address:i for i in decode(owner)}
    i=cache[owner].get(at)
    if i and i.mnemonic in ("call","jmp") and i.operands[0].type==X86_OP_IMM and i.operands[0].imm==dest:
        candidates.append(dict(raw(i),target=hex(dest),caller_fde=hex(owner)))
selected=[MAIN,TWIN,0x52563e0,0x55b8420,0x28c25c0]
bodies={hex(a):facts(a) for a in selected}
x,y=decode(MAIN),decode(TWIN)
assert len(x)==len(y)==4797
changes=[]
for a,b in zip(x,y):
    assert a.address-MAIN==b.address-TWIN and a.size==b.size and a.mnemonic==b.mnemonic
    if a.bytes!=b.bytes:
        changes.append({"offset":hex(a.address-MAIN),"timed":raw(a),"recording":raw(b)})
tables=[]
for owner,addr,count in [(MAIN,0x92729c,18),(TWIN,0x926c08,18),(0x28c25c0,0x5fbdf4,18)]:
    starts={i.address for i in decode(owner)}
    entries=[addr+struct.unpack("<i",read(addr+4*k,4))[0] for k in range(count)]
    assert all(a in starts for a in entries)
    tables.append({"owner":hex(owner),"address":hex(addr),"format":"18 signed little-endian i32 offsets relative to table base", "bytes":read(addr,72).hex(),"targets":list(map(hex,entries))})
anchors=[]
for a,lo,hi in [(MAIN,0x55b2743,0x55b276e),(MAIN,0x55b2a54,0x55b2ad3),(MAIN,0x55b7810,0x55b785b),(0x52563e0,0x52564a0,0x52564d8),(0x28c25c0,0x28c2852,0x28c28c0),(0x55b8420,0x55b928d,0x55b92b9)]:
    anchors += [raw(i) for i in decode(a) if lo<=i.address<hi]
# Descriptor and instruction-target corruption controls, without patching the ELF.
pdi=next(r for r in bodies[hex(MAIN)]["locations"] if r["path"].endswith("/asset/pdi.rs"))
assert pdi["line"]==32 and pdi["column"]==14
assert int(pdi["descriptor"],16)+1 not in rel
try:
    im.exact_fde(MAIN+1)
except Exception:
    pass
else:
    raise AssertionError("interior address accepted as FDE start")
assert next(c for c in candidates if c["target"]==hex(MAIN))["va"]=="0x52564be"
mut=bytearray(read(0x52564be,5)); mut[1]^=1
muti=next(md.disasm(bytes(mut),0x52564be)); assert muti.operands[0].imm!=MAIN
assert tables[0]["targets"][11]=="0x55b2a54"
assert tables[0]["targets"][12]!=tables[0]["targets"][11]
result={"artifact_sha256":SHA,"tools":{"python":platform.python_version(),"capstone":capstone.__version__},"options":{"decode":"x86-64 Intel; detail=True; skipdata=False; complete selected FDE linear sweeps","caller_search":"all .text E8/E9 candidates; require instruction boundary from FDE start","relocations":"all .rela.dyn; type 8 (RELATIVE)","execution":"none","normalization":"none"},"bodies":bodies,"incoming_direct_edges":candidates,"incoming_relative_pointers":[{"slot":hex(s),"target":hex(t)} for s,t in rel.items() if t in targets],"tables":tables,"twin_comparison":{"instructions_each":len(x),"same_offsets_sizes_mnemonics":True,"byte_different_instructions":len(changes),"differences":changes},"anchors":anchors,"negative_controls":{"changed_location_address_not_a_relocation":True,"interior_address_rejected_as_FDE_start":True,"changed_call_displacement_rejected":True,"different_arm_not_equal":True},"limits":["Linear decoding is not a recovered CFG or proof of reachability.","Indirect computed callers and unrelocated function pointers are not enumerated.","Source symbol, generic type parameters, and exclusive source-module owner remain unresolved.","Location path identifies an inlined source use, not necessarily the enclosing function owner."]}
serialized=json.dumps(result,indent=2,sort_keys=True)+"\n"
if "--write" in sys.argv: (HERE/"measurements.json").write_text(serialized, encoding="utf-8")
else: assert (HERE/"measurements.json").read_text(encoding="utf-8")==serialized,"measurement drift"
print(json.dumps({"result":"PASS","main_size":bodies[hex(MAIN)]["size"],"main_calls":len(bodies[hex(MAIN)]["calls"]),"main_locations":len(bodies[hex(MAIN)]["locations"]),"incoming_edges":candidates,"twin_byte_different_instructions":len(changes)},indent=2))
