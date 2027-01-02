"""RE-001 referrer export, offline placement of a Rust alloc cleanup edge."""
import runpy
from pathlib import Path

here = Path(__file__).resolve().parent
root = here.parent.parent
base = runpy.run_path(str(here.parent/"argv-parser/check.py"))
globals().update({k:base[k] for k in "sha native image rel struct md subprocess json windows".split()})
if not (__debug__ and sha(image)=="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"):
    raise AssertionError()
print("RE-001 #115",sha(image))
md.detail=True
start=0x24d2b00
src=root/"RE-002-node115-btree-layout-census"
peers=root/"RE-002-node115-collections-peer-relocations"
doc=json.loads((src/"census.json").read_bytes())
row,=[r for r in doc["records"] if r["start"]==start]
print(doc["toolchain"],row["symbol"],row["object"])
prior=json.loads((peers/"comparison.json").read_bytes())["records"][338]
if not (prior["start"]==start and prior["raw_difference_offsets"]==list(range(364,368))):
    raise AssertionError()
def load_body(path,record):
    off=record["source_offset"]
    code=path.read_bytes()[off:off+376]
    if not (sha(code)==record["source_body_sha256"]):
        raise AssertionError()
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
            if not (a not in fde):
                raise AssertionError()
            fde[a]=z
            print(line)

def block(a,z,log=True):
    ins=list(md.disasm(native(a,z-a),a))
    if not (sum(i.size for i in ins)==z-a):
        raise AssertionError()
    if log:
        for i in ins:
            print(hex(i.address),i.bytes.hex(),(i.mnemonic+" "+i.op_str).rstrip())
    return ins

def xref(i):
    if not (i.mnemonic=="call" and i.bytes[0]==0xe8):
        raise AssertionError()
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
        if not ("shrink_to..Guard" in w["label"] and w["end"]==z):
            raise AssertionError()
        if not (sha(blob)==s["body_sha256"]==sha(native(a,148))):
            raise AssertionError()
        guards.add(a)
        print("verified guard",hex(a),sha(blob))
if not (len(callers)==len(guards)==6 and start in callers):
    raise AssertionError()

def predict(group,options):
    used=set()
    for a in sorted(group):
        i,=block(a+363,a+368,False)
        g=xref(i)
        if not (g in options and g not in used):
            raise AssertionError()
        used.add(g)
    if not (len(options-used)==1):
        raise AssertionError()
    return next(iter(options-used))

chosen=predict(callers-{start},guards)
for a in sorted(callers):
    g=predict(callers-{a},guards)
    i,=block(a+363,a+368)
    if not (xref(i)==g):
        raise AssertionError()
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
        if not (f["width"]==4 and f["addend"]==-4 and f["kind"] in (4,9)):
            raise AssertionError()
        if not (code[k:k+4]==bytes(4)):
            raise AssertionError()
        value=dest+f["addend"]-(start+k)
        struct.pack_into("<i",code,k,value)
        fields.append(dict(f,destination=dest,displacement=value))
    return bytes(code),fields

placed,fields=place(chosen)
if not (placed[:364]+bytes(4)+placed[368:]==partial):
    raise AssertionError()
target=native(start,376)
if not (fde[start]==start+376==row["end"] and sha(target)==row["target_body_sha256"]):
    raise AssertionError()
if not (placed==target):
    raise AssertionError()
if not (place(prior["destinations"][6])[0]!=target):
    raise AssertionError()
for other in sorted(guards-{chosen}):
    wrong,_=place(other)
    diff=[j for j in range(376) if wrong[j]!=target[j]]
    if not (diff and set(diff)<=set(range(364,368))):
        raise AssertionError()
    print("wrong guard",hex(other),diff)
for f in fields:
    bad=bytearray(placed)
    bad[f["offset"]]^=1
    if not (bad!=target):
        raise AssertionError()
    print("rejected field mutation",f["offset"])
record=dict(id="node115-btl-24d2b00",target_sha256=sha(image),start=start,end=start+376,
            source_offset=0,source_body_sha256=sha(placed),target_body_sha256=sha(target),
            source="placed.hex",encoding="hex",resolved_relocations=fields,relocations=[])
print("equal positions raw, prior, placed / 376",
      [sum(x==y for x,y in zip(b,target,strict=True)) for b in (raw,partial,placed)])
print(json.dumps(record,sort_keys=True))
if not (json.loads((here/"record.json").read_bytes())==record):
    raise AssertionError()
if not (bytes.fromhex((here/"placed.hex").read_text())==placed):
    raise AssertionError()
if not (fde[0x273bb10]==0x273bd19 and fde[0x2daff70]==0x2db0089):
    raise AssertionError()
if not (xref(block(0x273bbe8,0x273bbed)[0])==0x2daff70):
    raise AssertionError()
ins={i.address:i for i in block(0x2daff70,0x2db005b)}
if not ([xref(ins[a]) for a in (0x2daff9c,0x2daffda,0x2db0013,0x2db0041)]==[
    0x23180c0,0x23b5a10,start,0x26cf880]):
    raise AssertionError()
slot=0x2db0056+ins[0x2db0050].operands[0].mem.disp
if not (slot==0x64e8650 and rel[slot]==0x4f408e0):
    raise AssertionError()
print("RELATIVE",hex(slot),hex(rel[slot]))
if not (ins[0x2db0011].op_str=="esi, esi"):
    raise AssertionError()
for a,b in [(0x2daff8f,0x2db0031),(0x2db0031,0x2db004b),(0x2daffac,0x2dafff4)]:
    if not (ins[a+ins[a].size].operands[0].imm==b):
        raise AssertionError()
if not ([ins[a].mnemonic for a in (0x2daff93,0x2db0035,0x2daffb0)]==["jae","jae","jbe"]):
    raise AssertionError()
def route(n,unique):
    if not (0<=unique<=n):
        raise AssertionError()
    t,u,v=[ins[a].operands[1].imm for a in (0x2daff8f,0x2db0031,0x2daffac)]
    return (0 if n<t else 0x26cf880 if n<u else rel[slot],start if unique<=v else 0x23b5a10)
for n,m,sort,rep in [(0,0,0,start),(1,1,0,start),(2,1,0x26cf880,start),
                     (20,20,0x26cf880,start),(21,21,0x4f408e0,start),
                     (64,64,0x4f408e0,start),(65,64,0x4f408e0,start),(65,65,0x4f408e0,0x23b5a10)]:
    if not (route(n,m)==(sort,rep)):
        raise AssertionError()
    print("rows before/after",n,m,hex(sort),hex(rep))

# Two equality sites and both straight-line exchange blocks. Project MOVs
# onto labelled bytes, including the split 8-byte copies in the first swap.
for a,z,jump in [(0x23180f0,0x231811a,"je"),(0x23182ca,0x2318302,"jne")]:
    code=block(a,z)
    if not ([i.mnemonic for i in code]==[
        "movdqu","movdqu","pcmpeqb","movd","movd","pcmpeqb","pand","pmovmskb","cmp",jump]):
        raise AssertionError()
    if not ([code[k].operands[1].size for k in (0,1,3,4)]==[16,16,4,4]):
        raise AssertionError()
    if not ([code[k].operands[1].mem.disp for k in (0,1,3,4)]==(
        [-80,0,16,-64] if jump=="je" else [0,-80,16,-64])):
        raise AssertionError()
    if not (code[-2].operands[1].imm==65535):
        raise AssertionError()

def swap(a,z,addresses,corrupt=False):
    mem=bytearray(range(160))
    regs={}
    for i in block(a,z,not corrupt):
        if not (i.mnemonic in ("movups","movdqu","mov")):
            raise AssertionError()
        d,s=i.operands
        def offset(o):
            if not (o.mem.index==0):
                raise AssertionError()
            k=addresses[i.reg_name(o.mem.base)]+o.mem.disp
            if not (0<=k<=160-o.size):
                raise AssertionError()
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
    if not (swap(a,z,addr)==bytes(range(80,160))+bytes(range(80))):
        raise AssertionError()
    print("retained incoming 80 bytes",hex(a))
if not (swap(0x2318302,0x2318368,{"r12":80,"rax":80},True)!=bytes(range(80,160))+bytes(range(80))):
    raise AssertionError()
print("rejected missing exchange store")
block(0x231824b,0x2318257)
block(0x2318296,0x23182ca)
block(0x2318368,0x2318384)
block(0x2318420,0x2318424)
block(0x26cf92b,0x26cf93d)
block(0x26cf9c5,0x26cf9e2)
load,=block(0x26cf8be,0x26cf8c5)
if not (load.address+load.size+load.operands[1].mem.disp==0x64dfb50):
    raise AssertionError()
imports=subprocess.check_output(["readelf","-Wr","artifacts/node/115/hl-node"],text=True)
imp,=[l for l in imports.splitlines() if l.startswith("00000000064dfb50 ")]
if not ("GLOB_DAT" in imp and "memcmp@" in imp):
    raise AssertionError()
print(imp)
