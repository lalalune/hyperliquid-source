"""RE-001 referrer export, offline placement of a Rust alloc cleanup edge."""
import runpy
from pathlib import Path

here = Path(__file__).resolve().parent
root = here.parent.parent
base = runpy.run_path(str(here.parent/"argv-parser/check.py"))
globals().update({k:base[k] for k in "sha native image rel struct md subprocess json windows".split()})
assert __debug__ and sha(image)=="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-001 #115",sha(image))
md.detail=True
start=0x24d2b00
src=root/"RE-002-node115-btree-layout-census"
peers=root/"RE-002-node115-collections-peer-relocations"
doc=json.loads((src/"census.json").read_bytes())
row,=[r for r in doc["records"] if r["start"]==start]
print(doc["toolchain"],row["symbol"],row["object"])
prior=json.loads((peers/"comparison.json").read_bytes())["records"][338]
assert prior["start"]==start and prior["raw_difference_offsets"]==list(range(364,368))
def load_body(path,record):
    off=record["source_offset"]
    code=path.read_bytes()[off:off+376]
    assert sha(code)==record["source_body_sha256"]
    print(path.name,off,sha(code))
    return code

raw=load_body(src/"bodies.bin",row)
partial=load_body(peers/"placed.bin",prior)
fde={}
for line in subprocess.check_output(["readelf","-wf","artifacts/node/115/hl-node"],text=True).splitlines():
    if " FDE " in line:
        a,z=[int(t,16) for t in line.split("pc=")[1].split()[0].split("..")]
        if (a in (0x273bb10,0x2daff70,0x23180c0,0x26cf880,0x4f408e0,0x23b5a10)
            or (0x2486000<=a<0x248b500 and z-a==148)
            or (0x24c0000<=a<0x24e0000 and z-a==376)):
            assert a not in fde
            fde[a]=z
            print(line)

def block(a,z,log=True):
    ins=list(md.disasm(native(a,z-a),a))
    assert sum(i.size for i in ins)==z-a
    if log:
        for i in ins:
            print(hex(i.address),i.bytes.hex(),(i.mnemonic+" "+i.op_str).rstrip())
    return ins

def xref(i):
    assert i.mnemonic=="call" and i.bytes[0]==0xe8
    return i.operands[0].imm

def layout(a,n):
    off=87 if n==376 else 65
    pair=block(a+off,a+off+8,False)
    return [(i.mnemonic,i.op_str) for i in pair]

# Restrict by complete extent and independent scale calculation, never by call displacement.
callers={a for a,z in fde.items() if z-a==376 and layout(a,376)==[
    ("lea","rsi, [rbx + rbx*4]"),("shl","rsi, 4")]}
guards=set()
for a,z in fde.items():
    if z-a!=148:
        continue
    if layout(a,148)==[("lea","rax, [r8 + r8*4]"),("shl","rax, 4")]:
        w=windows[a]
        s=w["source"]
        blob=Path(s["path"]).read_bytes()[s["offset"]:][:148]
        assert "shrink_to..Guard" in w["label"] and w["end"]==z
        assert sha(blob)==s["body_sha256"]==sha(native(a,148))
        guards.add(a)
        print("verified guard",hex(a),sha(blob))
assert len(callers)==len(guards)==6 and start in callers

def predict(group,options):
    used=set()
    for a in sorted(group):
        i,=block(a+363,a+368,False)
        g=xref(i)
        assert g in options and g not in used
        used.add(g)
    assert len(options-used)==1
    return next(iter(options-used))

chosen=predict(callers-{start},guards)
for a in sorted(callers):
    g=predict(callers-{a},guards)
    i,=block(a+363,a+368)
    assert xref(i)==g
    print("omit",hex(a),"predict",hex(g))
try:
    predict(sorted(callers)[:-2],guards)
except AssertionError:
    print("rejected ambiguous four peers")
else:
    raise AssertionError

# Reuse seven prior placements, replace only the rejected guard prediction.
def place(g):
    code=bytearray(raw)
    fields=[]
    for f,dest in zip(row["relocations"],prior["destinations"],strict=True):
        k=f["offset"]
        if k==364:
            dest=g
        assert f["width"]==4 and f["addend"]==-4 and f["kind"] in (4,9)
        assert code[k:k+4]==bytes(4)
        value=dest+f["addend"]-(start+k)
        struct.pack_into("<i",code,k,value)
        fields.append(dict(f,destination=dest,displacement=value))
    return bytes(code),fields

placed,fields=place(chosen)
assert placed[:364]+bytes(4)+placed[368:]==partial
target=native(start,376)
assert fde[start]==start+376==row["end"] and sha(target)==row["target_body_sha256"]
assert placed==target
assert place(prior["destinations"][6])[0]!=target
for other in sorted(guards-{chosen}):
    wrong,_=place(other)
    diff=[j for j in range(376) if wrong[j]!=target[j]]
    assert diff and set(diff)<=set(range(364,368))
    print("wrong guard",hex(other),diff)
for f in fields:
    bad=bytearray(placed)
    bad[f["offset"]]^=1
    assert bad!=target
    print("rejected field mutation",f["offset"])
record=dict(id="node115-btl-24d2b00",target_sha256=sha(image),start=start,end=start+376,
            source_offset=0,source_body_sha256=sha(placed),target_body_sha256=sha(target),
            source="placed.hex",encoding="hex",resolved_relocations=fields,relocations=[])
print("equal positions raw, prior, placed / 376",
      [sum(x==y for x,y in zip(b,target,strict=True)) for b in (raw,partial,placed)])
print(json.dumps(record,sort_keys=True))
assert json.loads((here/"record.json").read_bytes())==record
assert bytes.fromhex((here/"placed.hex").read_text(encoding="utf-8"))==placed
assert fde[0x273bb10]==0x273bd19 and fde[0x2daff70]==0x2db0089
assert xref(block(0x273bbe8,0x273bbed)[0])==0x2daff70
ins={i.address:i for i in block(0x2daff70,0x2db005b)}
assert [xref(ins[a]) for a in (0x2daff9c,0x2daffda,0x2db0013,0x2db0041)]==[
    0x23180c0,0x23b5a10,start,0x26cf880]
slot=0x2db0056+ins[0x2db0050].operands[0].mem.disp
assert slot==0x64e8650 and rel[slot]==0x4f408e0
print("RELATIVE",hex(slot),hex(rel[slot]))
assert ins[0x2db0011].op_str=="esi, esi"
for a,b in [(0x2daff8f,0x2db0031),(0x2db0031,0x2db004b),(0x2daffac,0x2dafff4)]:
    assert ins[a+ins[a].size].operands[0].imm==b
assert [ins[a].mnemonic for a in (0x2daff93,0x2db0035,0x2daffb0)]==["jae","jae","jbe"]
def route(n,unique):
    assert 0<=unique<=n
    t,u,v=[ins[a].operands[1].imm for a in (0x2daff8f,0x2db0031,0x2daffac)]
    return (0 if n<t else 0x26cf880 if n<u else rel[slot],start if unique<=v else 0x23b5a10)
for n,m,sort,rep in [(0,0,0,start),(1,1,0,start),(2,1,0x26cf880,start),
                     (20,20,0x26cf880,start),(21,21,0x4f408e0,start),
                     (64,64,0x4f408e0,start),(65,64,0x4f408e0,start),(65,65,0x4f408e0,0x23b5a10)]:
    assert route(n,m)==(sort,rep)
    print("rows before/after",n,m,hex(sort),hex(rep))

# Two equality sites and both straight-line exchange blocks. Project MOVs
# onto labelled bytes, including the split 8-byte copies in the first swap.
for a,z,jump in [(0x23180f0,0x231811a,"je"),(0x23182ca,0x2318302,"jne")]:
    code=block(a,z)
    assert [i.mnemonic for i in code]==[
        "movdqu","movdqu","pcmpeqb","movd","movd","pcmpeqb","pand","pmovmskb","cmp",jump]
    assert [code[k].operands[1].size for k in (0,1,3,4)]==[16,16,4,4]
    assert [code[k].operands[1].mem.disp for k in (0,1,3,4)]==(
        [-80,0,16,-64] if jump=="je" else [0,-80,16,-64])
    assert code[-2].operands[1].imm==65535

def swap(a,z,addresses,corrupt=False):
    mem=bytearray(range(160))
    regs={}
    for i in block(a,z,not corrupt):
        assert i.mnemonic in ("movups","movdqu","mov")
        d,s=i.operands
        def offset(o):
            assert o.mem.index==0
            k=addresses[i.reg_name(o.mem.base)]+o.mem.disp
            assert 0<=k<=160-o.size
            return k
        if d.type==1:
            k=offset(s)
            regs[i.reg_name(d.reg)]=mem[k:k+s.size]
        else:
            k=offset(d)
            if corrupt and i.address==0x2318310:
                continue
            mem[k:k+d.size]=regs[i.reg_name(s.reg)]
    return mem
for a,z,addr in [(0x2318135,0x231819d,{"rbx":80}),(0x2318302,0x2318368,{"r12":80,"rax":80})]:
    assert swap(a,z,addr)==bytes(range(80,160))+bytes(range(80))
    print("retained incoming 80 bytes",hex(a))
assert swap(0x2318302,0x2318368,{"r12":80,"rax":80},True)!=bytes(range(80,160))+bytes(range(80))
print("rejected missing exchange store")
block(0x231824b,0x2318257)
block(0x2318296,0x23182ca)
block(0x2318368,0x2318384)
block(0x2318420,0x2318424)
block(0x26cf92b,0x26cf93d)
block(0x26cf9c5,0x26cf9e2)
load,=block(0x26cf8be,0x26cf8c5)
assert load.address+load.size+load.operands[1].mem.disp==0x64dfb50
imports=subprocess.check_output(["readelf","-Wr","artifacts/node/115/hl-node"],text=True)
imp,=[l for l in imports.splitlines() if l.startswith("00000000064dfb50 ")]
assert "GLOB_DAT" in imp and "memcmp@" in imp
print(imp)
