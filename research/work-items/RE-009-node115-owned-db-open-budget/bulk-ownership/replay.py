"""RE-009 family ownership. From root with work/index/node-115-fde.tsv."""
import contextlib
import io
import json
import re
import runpy
import struct
import subprocess as sp
import tempfile
from pathlib import Path

assert __debug__
q = Path(__file__).resolve().parent
src = Path("src/node115-owned-db-open")
with contextlib.redirect_stdout(io.StringIO()):
    r = runpy.run_path(str(q.parent/"retained-options/replay.py"))
raw, fde, extent, cs, sha, slots = (r[k] for k in ("raw","fde","extent","cs","sha","slots"))
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
print("node115", sha(raw), "capstone", cs.__version__)
for tool in ["rustc","objdump","ar"]:
    print(sp.check_output([tool,"--version"],text=True).splitlines()[0])
code = {}
for a in (0x3d5ed10,0x5c409d0,0x5c416e0,0x5c40870,0x5c41320,0x5c3fc00,
          0x5c3f1b0,0x5c41140,0x5c41650,0x5d343c0,0x5c40d00):
    data = extent(a)
    print("FDE",hex(a),list(map(hex,fde[a])),sha(data))
    ins = list(md.disasm(data,a))
    assert sum(i.size for i in ins)==len(data)
    for i in ins:
        code[i.address]=i
        if a in (0x5c41140,0x5c41650,0x5d343c0,0x5c409d0) or (
                a==0x5c3f1b0 and (0x5c3f340<=i.address<0x5c3f416 or i.mnemonic=="call")):
            print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
for site,dest in [(0x3d5faad,0x5c409d0),(0x5c40a1a,0x5c416e0),(0x5c417ad,0x5c40870),
                  (0x5c40ac9,0x5c3f1b0),(0x5c41437,0x5c41140),(0x5c4180e,0x5c41650)]:
    i=code[site]
    assert i.mnemonic=="call" and i.operands[0].imm==dest
    print("edge",hex(site),i.bytes.hex(),i.op_str)
assert slots[0x64ec448]==0x5c41320 and slots[0x64e20a0]==0x5d343c0
assert slots[0x64df4a0]==0x635de30 and slots[0x64df4c0]==0x1680cab
for a in (0x5c40905,0x5c4091b,0x5c3f40e,0x5c3f579,0x5c3f8f3,0x5c3f914):
    i=code[a]
    print(hex(a),i.bytes.hex(),i.mnemonic,i.op_str)
assert code[0x5c40905].operands[1].mem.disp==code[0x5c3f40e].operands[0].mem.disp==0x110
assert code[0x5c4091b].operands[0].mem.disp==code[0x5c3f37d].operands[1].mem.disp==24
assert code[0x5c40b1d].operands[1].imm==21
assert code[0x5c3f3e0].operands[1].imm==11

# Full existing alloc builder with observed .text, GOT and panic data placements.
base=Path("research/work-items/RE-002-node115-rust-vendor-wave5-census")
rec=json.loads((base/"census.json").read_text())["records"][279]
a=rec["start"]
assert a==0x5c3f1b0
off=rec["source_offset"]
target=extent(a)
body=(base/"bodies.bin").read_bytes()[off:off+rec["end"]-a]
assert sha(body)==rec["source_body_sha256"] and sha(target)==rec["target_body_sha256"]
places="""64e20a0 64df9f8 64df4a0 64df480 64df480 64df480 5c3f100 64df568 64df508
64df568 64df568 64df508 64df508 64df490 9443c6 64c0e40 64df730 9443df 64c0e88
64df730 64df490 4585c0 64c0e58 64df730 64df490 64c0e70 64df830 64df4a0 64e20a0
64df4a0 5c3f100 63f0a50"""
bound=bytearray(body)
for rel,dest in zip(rec["relocations"],places.split(),strict=True):
    assert rel["kind"] in (2,4,9) and rel["width"]==4
    k=rel["offset"]
    struct.pack_into("<i",bound,k,int(dest,16)+rel["addend"]-a-k)
    print("builder",k,rel["kind"],dest)
assert bound==target
print("builder",sha(body),len(body),[i for i,(x,y) in enumerate(zip(body,target)) if x!=y],"placed",sha(bound))

def extract(tmp):
    sp.run(["rustc","--edition=2021","--crate-type=rlib","-O","-Ccodegen-units=16",
            "-Coverflow-checks=yes",q/"codegen.rs","-o",tmp/"libcg.rlib"],check=True)
    sp.run(["ar","x","libcg.rlib"],cwd=tmp,check=True)
    for obj in sorted(tmp.glob("*.o")):
        sections=sp.check_output(["objdump","-r",obj],text=True).split("RELOCATION RECORDS FOR [")
        for block in sections[1:]:
            name,tail=block.split("]:",1)
            if not name.startswith(".text."):
                continue
            for key in ("4fold17","insertion_sort_shift_left","10dying_next","9bulk_push",
                        "9from_iter","drop_in_place$LT$alloc..vec..Vec"):
                if key in name:
                    break
            else:
                continue
            sp.run(["objcopy","-O","binary","-j",name,obj,tmp/"body"],check=True)
            rels=[(int(k,16),kind,sym) for k,kind,sym in re.findall(
                r"^([0-9a-f]+)\s+R_X86_64_(\w+)\s+(\S+)-0x0000000000000004$",tail,re.M)]
            assert len(rels)==tail.count("R_X86_64_")
            yield key,(tmp/"body").read_bytes(),rels

def compare(tmp):
    records=[]
    for key,body,rels in extract(tmp):
        if key in ("9from_iter","9bulk_push"):
            print("experimental extent",key,len(body),sha(body))
            continue
        if key.startswith("drop"):
            addresses=[0x5c41140,0x5c41650]
            bindings=[("destroy",0x64e20a0),("sdallocx",0x64df4a0),("sdallocx",0x64df4a0)]
        elif key=="4fold17":
            addresses=[0x5c40870]
            nxt=("dying_next",0x5c40d00)
            bindings=[nxt,nxt,("sdallocx",0x64df4a0),nxt,("4drop",0x5c410b0),
                      ("_Unwind_Resume",0x63f0a50),("panic_in_cleanup",0x64df4c0)]
        elif key=="10dying_next":
            addresses=[0x5c40d00]
            bindings=[("sdallocx",0x64df4a0)]*4+[("anon.",0x64c0ed0),("unwrap_failed",0x64df830),
                       ("anon.",0x64c0ee8),("unwrap_failed",0x64df830)]
        else:
            addresses=[0x5c3fc00]
            bindings=[("memcmp",0x64dfb50)]*2
        for a in addresses:
            target=extent(a)
            assert len(body)==len(target)
            placed=bytearray(body)
            fixes=[]
            for (k,kind,sym),(label,dest) in zip(rels,bindings,strict=True):
                assert label in sym and kind in ("GOTPCREL","PLT32","PC32"), (sym,label)
                assert body[k:k+4]==bytes(4)
                struct.pack_into("<i",placed,k,dest-a-k-4)
                fixes.append(dict(offset=k,kind=kind,width=4,addend=-4,label=label,destination=hex(dest)))
            assert placed==target,(key,[i for i,(x,y) in enumerate(zip(placed,target)) if x!=y][:20])
            for k in (0,rels[0][0],len(body)-1):
                damaged=placed.copy()
                damaged[k]^=1
                assert damaged!=target
            record=dict(label=key,va=hex(a),size=len(body),node_sha256=sha(raw),
                        dependency="rust-alloc" if key=="10dying_next" else "rust-core",
                        source_sha256=sha(body),compiler_hex=body.hex(),target_sha256=sha(target),
                        raw_differences=[i for i,(x,y) in enumerate(zip(body,target)) if x!=y],
                        relocations=fixes,placed_equal=True,rejected=3)
            if record not in records:
                records.append(record)
    assert len(records)==5
    return records

with tempfile.TemporaryDirectory(dir="work") as t:
    records=compare(Path(t))
for record in records:
    print("placement",json.dumps(record,sort_keys=True))

requests,expected=[],[]
limit=code[0x5c3f3e0].operands[1].imm
threshold=code[0x5c40b1d].operands[1].imm
for n in [*range(2*threshold+1),(limit+1)**2-1,(limit+1)**2,(limit+1)**2+1,1025]:
    for period in [1,3,limit,n+1]:
        for direction in [1,-1]:
            keys=["" if i%period==0 else "é"+str(i%period) for i in range(n)][::direction]
            for explicit in [False,True]:
                names=keys+(["default"] if explicit else [])
                options=list(range(2,len(names)+2))
                all_names=names.copy()
                if names and not explicit:
                    all_names.append("default")
                    options.append(1)
                # Earlier insert keeps the last word. Sort by unsigned bytes.
                table={k.encode():v for v,k in enumerate(all_names,11)}
                pairs=sorted(table.items())
                for mode in ("ok","err","null","missing"):
                    requests.append(" ".join([mode]+[k or "-" for k in names]))
                    line="".join(f" o{i}" for i in options)
                    if mode=="ok" or (mode=="missing" and not names):
                        line+="".join(f" w{v}" for _,v in pairs)+" ok"
                        line+="".join(f" {k.decode()}={v}" for k,v in pairs)
                        line+="".join(f" d{v}" for _,v in pairs)
                    expected.append(line)
payload=("\n".join(requests)+"\n").encode()
print("requests",len(requests),sha(payload))
with tempfile.TemporaryDirectory(dir="work") as t:
    lib=Path(t)/"libnode115_owned_db_open.rlib"
    exe=Path(t)/"probe"
    for level in ("0","3"):
        rust=["rustc","--edition=2021","-Copt-level="+level]
        sp.run(rust+["--crate-name=node115_owned_db_open","--crate-type=rlib",
                     src/"lib.rs","-o",lib],check=True)
        sp.run(rust+[q/"probe.rs","--extern",f"node115_owned_db_open={lib}","-o",exe],check=True)
        output=sp.check_output([exe],input=payload)
        assert output.decode().splitlines()==expected
        print(level,len(expected),"matched",sha(output))
