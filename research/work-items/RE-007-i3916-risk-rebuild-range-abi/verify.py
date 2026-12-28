"""Static CFG certificate and compiler comparison. Never executes target code."""
import argparse
import hashlib
import importlib.util
import itertools
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import require, compare
from elf_index import sections
from fde_extents import eh_frame_records
PRIOR = ROOT / "research/work-items/RE-007-node115-margin-consumers/verify.py"
spec = importlib.util.spec_from_file_location("compiler", PRIOR)
c = importlib.util.module_from_spec(spec); spec.loader.exec_module(c)
c.BUILD = ["rustc", "+1.95.0", "--crate-type=lib", "--edition=2021", "-C", "opt-level=3",
           "-C", "overflow-checks=on", "-C", "codegen-units=16", "-C",
           "llvm-args=-simplifycfg-sink-common=false", "--emit=obj", str(HERE.relative_to(ROOT) / "probe.rs")]
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x3cd80d0, 0x3cd8292
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64); MD.detail = True

def digest(x): return hashlib.sha256(x).hexdigest()
def decode(code, start=0):
    ins=list(MD.disasm(code,start)); require(sum(i.size for i in ins)==len(code), "complete decode")
    return ins

def build():
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        units = list(c.objects(tmp))
    locations={}
    for rows, secs, names in units:
        for sym in names.values():
            if sym[3]=="OBJECT" and sym[2]=="24" and sym[6].isdigit():
                locations[sym[-1]]=secs[rows[int(sym[6])]["name"]]
    functions={}
    for rows, secs, names in units:
        for sym in names.values():
            if sym[3] != "FUNC" or not sym[6].isdigit(): continue
            if not any(x in sym[-1] for x in ("15recovered_range17h", "30find_leaf_edges_spanning_range17h", "VecDeque$LT$T$C$A$GT$15partition_point")): continue
            name=rows[int(sym[6])]["name"]
            code=secs[name]
            require(int(sym[1],16)==0 and int(sym[2])==len(code), "source symbol extent")
            fields=[dict(offset=o,width=4,kind=k & 0xffffffff,addend=a,symbol=names[k>>32][-1])
                    for o,k,a in c.relocations(secs.get(".rela"+name,b""))]
            pc=[o for o,k,a in c.relocations(secs.get(".rela.eh_frame",b""))
                if names[k>>32][-1]==name and a==0 and k & 0xffffffff==2]
            require(len(pc)==1 and struct.unpack_from("<I",secs[".eh_frame"],pc[0]+4)[0]==len(code), "source FDE "+sym[-1]+" "+str(pc))
            if "15recovered_range17h" in sym[-1]:
                for f in fields:
                    if f["kind"]==2:
                        loc=secs.get(f["symbol"],locations.get(f["symbol"],b""))
                        require(len(loc)==24 and struct.unpack_from("<QII",loc,8)==(79,1020,51),"source Location content")
                        f["location_hex"]=loc.hex()
            functions[sym[-1]]=(code, fields)
    return functions

# Abstract states encode valid lower/upper tags and only their key ordering.
# No concrete target instructions or captured pointers are executed. The
# transfer functions below classify CFG edges over this finite predicate domain.
STATES=set(itertools.product(range(3),range(3),(-1,0,1)))

def certificate(code, body_entry, empty_entry):
    ins=decode(code); by={i.address:i for i in ins}
    require(code[:35].hex()=="554157415641554154534883ec284989f64889fb488b02488b6a10488d72084c8d6218", "ABI prelude")
    tests={"rax":0,"eax":0,"rbp":1,"ebp":1}
    seen=set(); results={"body":set(),"empty":set()}; edges=[]
    def walk(pc, states, predicate=None):
        require(bool(states),"nonempty abstract state")
        if pc in (body_entry,empty_entry):
            results["body" if pc==body_entry else "empty"].update(states); return
        require(35<=pc<body_entry and pc in by,"guard CFG destination")
        i=by[pc];seen.add(pc)
        if i.mnemonic=="test":
            a,b=[x.strip() for x in i.op_str.split(",")]
            require(a==b and a in tests,"tag zero test")
            predicate=("tag",tests[a],0)
        elif i.mnemonic=="cmp":
            a,b=[x.strip() for x in i.op_str.split(",")]
            if a in tests:
                require(b in ("1","2"),"tag immediate");predicate=("tag",tests[a],int(b))
            else:
                require(i.op_str=="rcx, qword ptr [r12]","unsigned key comparison");predicate=("keys",)
        elif i.mnemonic=="mov":
            require(i.op_str=="rcx, qword ptr [rsi]" and all(s[0]!=2 and s[1]!=2 for s in states),"finite lower key read")
        elif i.mnemonic=="jmp":
            edges.append([pc,i.operands[0].imm,"always",len(states)])
            walk(i.operands[0].imm,states,predicate);return
        elif i.mnemonic.startswith("j"):
            require(predicate is not None and i.mnemonic in ("je","jne","jb","ja","jae","jbe"),"guard conditional")
            def accepts(s):
                relation=s[2] if predicate[0]=="keys" else (s[predicate[1]]>predicate[2])-(s[predicate[1]]<predicate[2])
                return {"je":relation==0,"jne":relation!=0,"jb":relation<0,"ja":relation>0,"jae":relation>=0,"jbe":relation<=0}[i.mnemonic]
            yes={s for s in states if accepts(s)}; no=states-yes
            for dest, subset, label in [(i.operands[0].imm,yes,i.mnemonic),(pc+i.size,no,"otherwise")]:
                if subset: edges.append([pc,dest,label,len(subset)]);walk(dest,subset,predicate)
            return
        else: raise ValueError("unexpected guard instruction "+i.mnemonic)
        walk(pc+i.size,states,predicate)
    walk(35,STATES)
    require(seen=={i.address for i in ins if 35<=i.address<body_entry},"guard instruction coverage")
    require(results["body"].isdisjoint(results["empty"]) and results["body"]|results["empty"]==STATES,"predicate partition")
    expected={s for s in STATES if s[0]!=2 and s[1]!=2 and (s[2]>0 or (s[:2]==(1,1) and s[2]==0))}
    require(results["empty"]==expected,"range bound semantics")
    return dict(body_entry=body_entry,empty_entry=empty_entry,edges=edges,
                accepted=sorted(results["body"]),rejected=sorted(results["empty"]),
                guard_instructions=[dict(offset=i.address,hex=i.bytes.hex(),asm=i.mnemonic+" "+i.op_str)
                                    for i in ins if 35<=i.address<body_entry])

def check_regions(source,target,fields):
    require((len(source),len(target))==(437,450),"region extents")
    require(source[:35]==target[:35],"prefix equality")
    comparison=compare(source[87:],target[100:],fields)
    require(comparison["non_relocation_difference_offsets"]==list(range(292,314)),"unclassified suffix mismatch")
    expected=sorted(["qword ptr [rbx], 1","qword ptr [rbx + 8], rdx","qword ptr [rbx + 0x10], rsi","qword ptr [rbx + 0x18], rax","qword ptr [rbx + 0x20], rcx"])
    for stores in (decode(source[378:401]),decode(target[391:414])):
        require(len(stores)==5 and all(i.mnemonic=="mov" for i in stores) and sorted(i.op_str for i in stores)==expected,"disjoint output stores")
    return comparison,expected

def measure():
    image=(ROOT / "artifacts/node/115/hl-node").read_bytes();require(digest(image)==SHA,"target digest")
    secs=sections(image);fdes={f["start"]:f for f in eh_frame_records(image)[1]}
    def at(va,n):
        s,=[s for s in secs if s["address"] and s["type"]!=8 and s["address"]<=va and va+n<=s["address"]+s["size"]]
        off=s["offset"]+va-s["address"];return image[off:off+n]
    require(fdes[START]["end"]==END,"target FDE")
    functions=build();require(functions==build(),"two-build drift")
    symbol,=[s for s in functions if "15recovered_range17h" in s]
    source,fields=functions[symbol];target=at(START,END-START)
    require((len(source),len(target))==(437,450),"complete extents")
    src_cert=certificate(source,87,255);dst_cert=certificate(target,100,268)
    require(src_cert["accepted"]==dst_cert["accepted"],"guard equivalence")
    # These are basic-block-aligned subregions, NOT a full extent match.
    suffix_fields=[dict(f,offset=f["offset"]-87) for f in fields]
    require(all(f["offset"]>=87 and f["width"]==4 and f["addend"]==-4 and source[f["offset"]:f["offset"]+4]==bytes(4) for f in fields),"RELA operands")
    comparison,expected_stores=check_regions(source,target,suffix_fields)
    dynsec=next(s for s in secs if s["name"]==".rela.dyn")
    dyn={a:v for a,k,v in c.relocations(image[dynsec["offset"]:dynsec["offset"]+dynsec["size"]]) if k==8}
    helpers=[]; relocations=[]
    for f in fields:
        off=f["offset"]+13;dest=START+off+4+struct.unpack_from("<i",target,off)[0]
        record=dict(f,target_offset=off,target_destination=dest)
        if f["kind"]==4:
            require(f["symbol"] in functions,"missing compiled callee")
            body,rel=functions[f["symbol"]]
            require(dest in fdes and fdes[dest]["end"]-dest==len(body),"callee FDE")
            measured=compare(body,at(dest,len(body)),rel)
            require(measured["relocation_qualified"],"callee code mismatch "+str(measured))
            helpers.append(dict(source_symbol=f["symbol"],target_fde=fdes[dest],bytes=len(body),sha256=digest(body),relocations=rel,comparison=measured))
            record["role"]="tree boundary search" if dest==0x35c14a0 else "count through" if dest==0x4550ee0 else "count below"
            require(dest in (0x35c14a0,0x4550ee0,0x45510d0),"callee identity")
        elif f["kind"]==9:
            require("slice_index_fail" in f["symbol"] and dest==0x64df570,"panic slot")
            record.update(role="slice bounds panic",relative_addend=dyn[dest],callee_fde=fdes[dyn[dest]])
        else:
            require(f["kind"]==2 and dest==0x6484f70,"range source Location")
            n,line,col=struct.unpack_from("<QII",at(dest,24),8)
            require(0<n<500,"Location length")
            path=at(dyn[dest],n).decode()
            require(path.endswith("library/core/src/slice/index.rs") and (line,col)==(1020,51),"Location path "+path+" "+str((line,col)))
            record.update(role="deque range Location",path=path,line=line,column=col,raw=at(dest,24).hex())
        relocations.append(record)
    controls=[]
    def reject(label,fn):
        try:fn()
        except (ValueError,KeyError):controls.append(label)
        else:raise ValueError("accepted mutation "+label)
    for label,blob,entry,empty in [("source",source,87,255),("target",target,100,268)]:
        for i in decode(blob):
            if 35<=i.address<entry and i.mnemonic in ("jb","ja"):
                changed=bytearray(blob)
                # Change strict unsigned comparison to its inclusive counterpart.
                pos=i.address+(1 if i.bytes[0]==15 else 0)
                changed[pos]^=4 if i.mnemonic=="jb" else 1
                reject(label+" guard "+str(i.address),lambda b=bytes(changed),e=entry,z=empty:certificate(b,e,z))
        reject(label+" wrong body boundary",lambda b=blob,e=entry,z=empty:certificate(b,e+1,z))
    for off in [0,87,380]:
        bad=bytearray(source);bad[off]^=1
        reject("source byte "+str(off),lambda b=bytes(bad):check_regions(b,target,suffix_fields))
    reject("missing relocation",lambda:check_regions(source,target,suffix_fields[1:]))
    reject("short source",lambda:check_regions(source[:-1],target,suffix_fields))
    reject("short target",lambda:check_regions(source,target[:-1],suffix_fields))
    for h in {h["target_fde"]["start"]:h for h in helpers}.values():
        body, rel=functions[h["source_symbol"]]
        dest=h["target_fde"]["start"]
        bad=bytes([body[0]^1])+body[1:]
        reject("callee opcode "+hex(dest),lambda b=bad,d=dest,r=rel:require(compare(b,at(d,len(b)),r)["relocation_qualified"],"helper mismatch"))
    body,rel=functions[next(h["source_symbol"] for h in helpers if h["target_fde"]["start"]==0x4550ee0)]
    reject("through mapped to below",lambda:require(fdes[0x45510d0]["end"]-0x45510d0==len(body),"callee extent"))

    witnesses=[]
    for owner,end,pc in [(0x38b5300,0x38b54a9,0x38b532d),(0x38b54b0,0x38b55f3,0x38b54dd)]:
        require(fdes[owner]["end"]==end,"caller FDE")
        i,=[i for i in decode(at(owner,end-owner),owner) if i.address==pc]
        require(i.mnemonic=="call" and i.operands[0].imm==START,"margin caller")
        witnesses.append(dict(fde=fdes[owner],pc=pc,hex=i.bytes.hex()))
    return source,dict(target_sha256=SHA,source_symbol=symbol,build=c.BUILD,
        compiler=subprocess.check_output(["rustc","+1.95.0","-Vv"],text=True),capstone=capstone.__version__,
        input_sources={str(p.relative_to(ROOT)):digest(p.read_bytes()) for p in [HERE/"probe.rs",ROOT/"src/clearinghouse/src/margin_tiers.rs",PRIOR]},
        target_fde=fdes[START],source_length=len(source),target_length=len(target),full_comparison="extent-mismatch",
        source_sha256=digest(source),target_sha256_body=digest(target),prefix_equal_bytes=35,store_permutation=dict(source_start=378,target_start=391,length=23,stores=expected_stores),
        suffix=dict(source_start=87,target_start=100,**comparison),
        source_guard=src_cert,target_guard=dst_cert,relocations=relocations,helpers=helpers,
        callers=witnesses,negative_controls=controls,
        limitations=["Full function remains unequal extent, 437 versus 450 bytes; no identity credit",
        "The 27-state guard certificate assumes valid Bound tags and readable key values; it does not execute native code",
        "Helper instruction matches reuse alloc recovery; internal helper relocations remain masked",
        "Five independent output stores are permuted; byte differences are retained, never masked",
        "Panic body, original Location reproduction, unwind tables and whole-ELF linking remain open",
        "Disabling common-code sinking is a reconstruction option, not established original build provenance"])

if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--write",action="store_true");args=p.parse_args()
    code,doc=measure()
    for name,text in [("source.hex",code.hex()+"\n"),("comparison.json",json.dumps(doc,indent=2)+"\n")]:
        if args.write:(HERE/name).write_text(text, encoding="utf-8")
        require((HERE/name).read_text(encoding="utf-8")==text,name+" drift")
    print("Full extent mismatch: 437 source / 450 target; 35-byte prefix and 350-byte suffix compared")
    print("27-state static guard partition agrees; 5 call sites bind to 3 relocation-qualified alloc helpers; controls:",len(doc["negative_controls"]))
