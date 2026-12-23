"""Issue 11390 named lead families. No registry edits or ownership by proximity."""
from pathlib import Path
from collections import Counter, defaultdict
import mmap
import subprocess
import struct
import sys
import json

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86_const import X86_REG_RIP, X86_OP_MEM, X86_OP_IMM
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
from byte_progress import digest, compare
from fde_extents import eh_frame_records

HERE = Path(__file__).resolve().parent
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
LEADS = [0x1cb18b0,0x1cfc450,0x1d07d00,0x1cf6810,0x350e7e0,0x28aa370,0x28ab0a0,0x5373e40,0x5374b70,0x4e41510,
         0x42fedf0,0x4256050,0x42db960,0x4e6b610,0x2ac3a80,0x2a9ff60,0x3007980,
         0x18802e0,0x5832c50,0x58371e0,0x2344d70,0x26707f0,0x2e35db0,0x55ea030,
         0x144dd50,0x15a9c50,0x174d9c0,0x2aa31b0,0x2c8dca0]
MD = Cs(CS_ARCH_X86, CS_MODE_64)
MD.detail = True

class Node:
    def __init__(self):
        with open("artifacts/node/115/hl-node","rb") as f:
            self.data = mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
            assert digest(self.data) == SHA
            self.frames = {r["start"]:r for r in eh_frame_records(self.data)[1]}
            e = ELFFile(f)
            self.secs = {s.name:(s["sh_addr"],s["sh_offset"],s["sh_size"]) for s in e.iter_sections()}
            self.slots = {a:v for a,k,v in struct.iter_unpack("<QQq",e.get_section_by_name(".rela.dyn").data()) if k==8}

    def read(self,a,n,section=".text"):
        va,off,size = self.secs[section]
        assert va <= a and a+n <= va+size, (hex(a),section,n)
        return self.data[off+a-va:off+a-va+n]

    def body(self,a):
        return self.read(a,self.frames[a]["end"]-a)

REFERENCE = "e6b04c0624a464a157480899c1705ceb3c8857b5"

def registry():
    # Keep historical ownership comparisons stable when new windows are accepted.
    with subprocess.Popen(["git", "cat-file", "--batch"], stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE) as proc:
        def read(path):
            proc.stdin.write(f"{REFERENCE}:{path}\n".encode())
            proc.stdin.flush()
            header=proc.stdout.readline().split()
            assert len(header)==3 and header[1]==b"blob", (REFERENCE,path)
            data=proc.stdout.read(int(header[2]))
            assert proc.stdout.read(1)==b"\n"
            return json.loads(data)
        root=read("research/byte-windows.json")
        assert root["targets"]["node115"]["sha256"]==SHA
        for path in [None]+root["shards"]:
            shard=root if path is None else read(path)
            for row in shard["windows"]:
                if row["target"]=="node115":
                    yield row

def snapshot(w,target):
    ref=w["source"]
    assert ref["encoding"]=="binary"
    with open(ref["path"],"rb") as f:
        f.seek(ref["offset"])
        source=f.read(ref.get("length",len(target)))
    assert digest(source)==ref["body_sha256"] and digest(target)==w["target_body_sha256"]
    rel=w.get("relocations",[])
    if isinstance(rel,dict):
        if "pointer" in rel:
            pointer=rel["pointer"]
            rel=json.loads(Path(rel["path"]).read_bytes())
            for i in pointer:
                rel=rel[i]
        else:
            raise ValueError(w["id"])
    if len(source)!=len(target):
        return dict(id=w["id"],source_length=len(source),extent_mismatch=True)
    c=compare(source,target,rel or [])
    return dict(id=w["id"],dependency=w.get("dependency"),component=w["component"],
                source_sha256=digest(source),raw=c["raw_equal_bytes"],fixed=c["non_relocation_bytes"],
                fixed_equal=c["equal_non_relocation_bytes"],fixed_diff=c["non_relocation_difference_offsets"])

def family(node,by_size,va):
    raw=node.body(va)
    candidates=by_size[len(raw)]
    # This screen is for gathering possible copies only, never for object qualification.
    fields=[]
    end=va
    for ins in MD.disasm(raw,va):
        assert ins.address==end
        end+=ins.size
        if ins.mnemonic in ("call","jmp") and ins.imm_size==4 and ins.operands[0].type==X86_OP_IMM:
            if not va <= ins.operands[0].imm < va+len(raw):
                fields.append(ins.address-va+ins.imm_offset)
        if ins.disp_size==4 and any(x.type==X86_OP_MEM and x.mem.base==X86_REG_RIP for x in ins.operands):
            fields.append(ins.address-va+ins.disp_offset)
    assert end==va+len(raw)
    spans=list(zip([0]+[i+4 for i in fields],fields+[len(raw)]))
    peers=[]
    for a in sorted(candidates):
        body=node.body(a)
        if all(raw[l:r]==body[l:r] for l,r in spans):
            peers.append(a)
    return peers,len(candidates),fields

def run():
    node=Node()
    text,_,size=node.secs[".text"]
    sizes=defaultdict(list)
    for a,row in node.frames.items():
        if text<=a<text+size:
            sizes[row["end"]-a].append(a)
    families={}
    chosen=set()
    for a in LEADS:
        peers,count,fields=family(node,sizes,a)
        families[hex(a)]=dict(length=len(node.body(a)),same_extent=count,peers=[hex(x) for x in peers],
                              screen_fields=fields)
        chosen.update(peers)
    chosen.update([0x15a9730,0x15a8900,0x15ab130,0x174d750,0x174ccc0,0x174dd00,0x2a9ded0,0x2a938c0,
                   0x2aae2f0,0x2cce7a0,0x24722c0,0x244b6e0,0x2829ea0,0x1c5faf0,0x1cbcc30,0x26ab5f0,0x1c59bf0])
    chosen.update(int(x.split()[0],16) for x in Path("research/work-items/RE-002-node115-alloc-evidence-inventory/open.tsv").read_text().splitlines()[1:])
    rows={}
    for w in registry():
        a=w["start"]
        if a in chosen and node.frames[a]["end"]==w["end"]:
            rows[a]=w
    print("Named lead, FDE length, exact registered placements in the structural group")
    group={}
    for a in LEADS:
        f=families[hex(a)]
        left=[]
        for p in f["peers"]:
            b=int(p,16)
            if b not in rows:
                left.append(p)
            group[p]=dict(target_sha256=digest(node.body(b)),frame=node.frames[b],
                          registration=snapshot(rows[b],node.body(b)) if b in rows else None)
        print(hex(a),f["length"],len(f["peers"])-len(left),"/",len(f["peers"]),*left)
    earlier=Path("research/work-items/RE-002-node115-alloc-evidence-inventory/open.tsv")
    historical=Counter()
    still=[]
    for line in earlier.read_text().splitlines()[1:]:
        addr,end,n,tier,loc,cl,callers,was=line.split("\t")
        a=int(addr,16)
        assert node.frames[a]["end"]==int(end,16)
        if a in rows:
            historical[rows[a].get("dependency") or rows[a]["component"]]+=1
        else:
            still.append((addr,end,tier,loc,cl))
    print("Historical alloc leads without exact registry extent",len(still),Counter(x[2] for x in still))
    helpers={hex(a):rows[a]["id"] for a in sorted(rows) if hex(a) not in group}
    return dict(target_sha256=SHA,families=families,placements=group,other_registrations=helpers,
                old_ledger_sha256=digest(earlier.read_bytes()),old_ledger_registered_by_owner=historical,
                old_ledger_unregistered=still)

if __name__=="__main__":
    assert __debug__
    out=HERE/"families.json"
    report=(json.dumps(run(),sort_keys=True,separators=(",",":"))+"\n").encode()
    if sys.argv[1:]==["--write"]:
        out.write_bytes(report)
    else:
        assert not sys.argv[1:] and out.read_bytes()==report
