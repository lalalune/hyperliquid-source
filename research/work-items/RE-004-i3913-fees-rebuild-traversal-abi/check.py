#!/usr/bin/env python3
"""Static compiler/FDE/relocation comparison; no target or candidate execution."""
from pathlib import Path
import hashlib, io, json, struct, subprocess, sys
import capstone
from elftools.elf.elffile import ELFFile
P=Path(__file__).resolve().parent
ROOT=P.parents[2]
OUT=ROOT/"work/worker28/traversal-abi"
OUT.mkdir(parents=True,exist_ok=True)
sys.path.insert(0,str(ROOT/"tools"))
from fde_extents import fde_extents
sha=lambda b:hashlib.sha256(b).hexdigest()
blob=(ROOT/"artifacts/node/115/hl-node").read_bytes()
SHA="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
assert sha(blob)==SHA
elf=ELFFile(io.BytesIO(blob))
def read(va,n):
 for s in elf.iter_sections():
  a=s["sh_addr"]
  if s["sh_type"]!="SHT_NOBITS" and a<=va and va+n<=a+s["sh_size"]:
   return s.data()[va-a:va-a+n]
 raise AssertionError(hex(va))
_,frames,_=fde_extents(blob)
frames={r["start"]:r for r in frames}
def frame(va):
 r=frames[va].copy()
 for key in ["fde","cie"]:
  a=r[key];r[key+"_raw"]=read(a,4+int.from_bytes(read(a,4),"little")).hex()
 return r
cs=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);cs.detail=True

def build(i):
 obj=OUT/f"build{i}.o"
 cmd=["rustc","+1.95.0","--edition","2024","--crate-type","lib","--emit=obj","-C","opt-level=3","-C","panic=abort","-C","relocation-model=static",str(P/"bridge.rs"),"-o",str(obj)]
 subprocess.run(cmd,check=True,capture_output=True)
 e=ELFFile(io.BytesIO(obj.read_bytes()));st=e.get_section_by_name(".symtab");result={}
 for name in ["fee_drive","fee_bridge"]:
  sym=st.get_symbol_by_name(name)[0];sec=e.get_section(sym["st_shndx"])
  body=sec.data()[sym["st_value"]:sym["st_value"]+sym["st_size"]]
  rel=e.get_section_by_name(".rela"+sec.name);sy=e.get_section(rel["sh_link"])
  rows=[dict(offset=r["r_offset"],type=r["r_info_type"],addend=r["r_addend"],symbol=sy.get_symbol(r["r_info_sym"]).name) for r in rel.iter_relocations()]
  result[name]=(body,rows)
 return result,cmd
first,cmd=build(1);second,_=build(2);assert first==second
raw,rels=first["fee_drive"]
start,end=0x3ddba40,0x3ddbabe
assert frame(start)["end"]==end and len(raw)==end-start==126
body=read(start,end-start)
# These are explicit destination bindings from static xrefs, not independent
# proof of the external helper implementations or their source identities.
bindings={"tls_cell":0x5bbd780,"REGISTRY":0x64e4e70,"traverse":0x3ebec70}
assert [(r["offset"],r["type"],r["symbol"]) for r in rels]==[(27,4,"tls_cell"),(49,2,"REGISTRY"),(105,4,"traverse")]
placed=bytearray(raw);mask=set()
for r in rels:
 off=r["offset"];assert r["addend"]==-4
 encoded=struct.pack("<i",bindings[r["symbol"]]+r["addend"]-(start+off))
 placed[off:off+4]=encoded;mask.update(range(off,off+4))
 r.update(destination=hex(bindings[r["symbol"]]),encoded=encoded.hex())
assert placed==body
assert all(raw[i]==body[i] for i in range(len(raw)) if i not in mask)
restored=bytearray(placed)
for r in rels:restored[r["offset"]:r["offset"]+4]=raw[r["offset"]:r["offset"]+4]
assert restored==raw
for i in range(126):
 corrupt=bytearray(placed);corrupt[i]^=1;assert corrupt!=body
for r in rels:
 off=r["offset"];wrong=struct.pack("<i",bindings[r["symbol"]]+8+r["addend"]-(start+off))
 assert wrong!=body[off:off+4]
assert body[:-1]!=placed and body+b"\x00"!=placed
ins=list(cs.disasm(body,start));assert sum(i.size for i in ins)==126
starts={i.address for i in ins}
for i in ins:
 if i.mnemonic.startswith("j"):assert i.operands[0].imm in starts
for r in rels:
 matches=[i for i in ins if i.address+i.imm_offset==start+r["offset"] and i.imm_size==4 or i.address+i.disp_offset==start+r["offset"] and i.disp_size==4]
 assert len(matches)==1 and matches[0].mnemonic=="call"
# Actual RELATIVE record at the indirect call slot, not a guessed function pointer.
slot=[r for r in elf.get_section_by_name(".rela.dyn").iter_relocations() if r["r_offset"]==bindings["REGISTRY"]]
assert len(slot)==1 and slot[0]["r_info_type"]==8
registry=slot[0]["r_addend"]
helpers=[frame(a) for a in [bindings["tls_cell"],bindings["traverse"],registry]]
# Call chain tying this scheduler adapter to the fee solvency path.
xrefs=[]
for site,dest in [(0x36a5cb2,0x457cbf0),(0x457cc9b,start)]:
 b=read(site,5);assert b[0]==0xe8 and site+5+int.from_bytes(b[1:],"little",signed=True)==dest
 xrefs.append(dict(site=hex(site),destination=hex(dest),bytes=b.hex()))
bridge,brel=first["fee_bridge"]
bstart,bend=0x457cbf0,0x457ccac
assert frame(bstart)["end"]==bend
assert len(bridge)==180 and bend-bstart==188
# Boundary controls for the recovered unsigned split-count expression.
limits=[0,1,6,(1<<64)-2,(1<<64)-1]
cases=[dict(count=n,available=a,splits=max(a,int(n==(1<<64)-1))) for n in limits for a in limits]
assert next(x for x in cases if x["count"]==(1<<64)-1 and x["available"]==0)["splits"]==1
assert next(x for x in cases if x["count"]==6 and x["available"]==0)["splits"]==0
record=dict(target_sha256=SHA,source_sha256=sha((P/"bridge.rs").read_bytes()),rustc=subprocess.check_output(["rustc","+1.95.0","--version"],text=True).strip(),
 tools=dict(capstone=capstone.__version__,objdump=subprocess.check_output(["objdump","--version"],text=True).splitlines()[0]),
 build_options=cmd[2:-3],two_builds_identical=True,range=[hex(start),hex(end)],fde=frame(start),
 compiler_sha256=sha(raw),target_body_sha256=sha(body),bound_body_sha256=sha(placed),
 compiler_raw_equal=sum(a==b for a,b in zip(raw,body)),unmasked_equal=114,mask_bytes=12,relocation_bound_equal=126,
 relocations=rels,registry_slot=dict(address=hex(bindings["REGISTRY"]),type="R_X86_64_RELATIVE",addend=hex(registry)),helper_frames=helpers,
 xrefs=xrefs,controls=dict(single_byte_corruptions=126,wrong_destinations=3,extent_controls=2,split_boundary_cases=cases),
 outer_bridge=dict(range=[hex(bstart),hex(bend)],fde=frame(bstart),compiler_length=len(bridge),target_length=bend-bstart,compiler_sha256=sha(bridge),target_sha256=sha(read(bstart,bend-bstart)),status="extent-mismatch",relocations=brel),
 captured_execution=False,candidate_execution=False,whole_function_behavior_proven=False)
# Repeatability includes full records, addresses, compiler bytes and mismatch.
if (P/"comparison.json").exists():assert json.loads((P/"comparison.json").read_text(encoding="utf-8"))==record
(OUT/"comparison.json").write_text(json.dumps(record,indent=2)+"\n", encoding="utf-8")
(OUT/"compiler.bin").write_bytes(raw)
(OUT/"bound.bin").write_bytes(placed)
(OUT/"observations.txt").write_text("\n".join(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip() for i in ins)+"\n", encoding="utf-8")
print(json.dumps(dict(driver_bytes=126,unmasked_equal=114,relocation_bindings=3,bound_equal=126,outer_bridge_lengths=[len(bridge),188],single_byte_controls=126,two_builds_identical=True)))
