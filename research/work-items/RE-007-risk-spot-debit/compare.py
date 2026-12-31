"""Compare the complete split and track objects with node #115."""
import json
from pathlib import Path
import struct
import sys

import capstone as cs

sys.path.insert(0, "research/work-items/RE-007-risk-margin-bin")
from check import elf, frame, need, uw, read_build

HERE = Path(__file__).resolve().parent
VA = 0x5aefb10
LOOKUP = [0x4ef4a80, 0x582c1a0, 0x4dc9f80, 0x4da7b80]
CREDIT = LOOKUP + [0x3c003c0]
SUB = [0x6487478, 0x64e4ea8]
ADD = [0x6487460, 0x64e4ea8]
DEST = (LOOKUP + SUB + CREDIT + SUB + [0x64e4eb0] + CREDIT + SUB
        + [0x4dc0cd0, 0x4da6840] + SUB + ADD + [0x6476690, 0x64df830] + ADD*3)
NAMES = dict(zip(LOOKUP, ["lookup", "default_user", "token_entry", "default_balance"]))
NAMES.update({0x3c003c0:"track", 0x4dc0cd0:"pool_entry", 0x4da6840:"default_pool",
              0x64e4ea8:"report", 0x64e4eb0:"payout", 0x64df830:"unwrap_failed"})
SLOTS = (0x64e4ea8, 0x64e4eb0, 0x64df830)
MD = cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
MD.detail = True


def compare(code, rel, raw):
    """Whole extent comparison, then the observed destination of every operand."""
    result = elf.bp.compare(code, raw, elf.strip(rel))
    need(result["relocation_qualified"], "text outside relocations")
    fields = []
    for r, dest in zip(rel, DEST, strict=True):
        off = r["offset"]
        need(r["width"] == 4 and r["addend"] == -4 and code[off:off+4] == bytes(4), "field")
        need(VA+off+4+struct.unpack_from("<i", raw, off)[0] == dest, "destination")
        if dest in NAMES:
            need(NAMES[dest] in r["symbol"], "call")
            need(r["kind"] == (9 if dest in SLOTS else 4), "call relocation")
        else:
            need(r["kind"] == 2 and ".data.rel.ro" in r["symbol"], "location")
        fields.append(dict(**r, target=dest))
    return result, fields


TRACK = 0x3c003c0
TARGETS = [0x3dc5720,0x39348a0,0x45537a0,0x3892850,0x39348a0,0x458b740,
           0x64df4a0,0x64dfb50,0x3f17ca0,0x370e120,0x64df4a0,0x63f0a50,0x63f0a50]


def tracker(t,node,a,b):
    sym, = [s for s in a if "5track17h" in s]
    code,rel,p = a[sym]
    need((code,rel)==b[sym][:2] and len(code)==t.fde_extent(TRACK)==1085,"tracker extent")
    raw = t.read(TRACK,len(code))
    print("tracker",sym,hex(TRACK),hex(TRACK+len(code)))
    print("source",code.hex())
    print("target",raw.hex())
    result = elf.bp.compare(code,raw,elf.strip(rel))
    need(result["relocation_qualified"] and result["raw_equal_bytes"]==1037,"tracker text")
    placed = bytearray(code)
    masked = set()
    helpers = {}
    for field,dest in zip(rel,TARGETS,strict=True):
        off = field["offset"]
        need(field["width"]==4 and field["addend"]==-4 and code[off:off+4]==bytes(4),"tracker field")
        need(field["kind"]==(9 if dest in (0x64df4a0,0x64dfb50) else 4),"tracker kind")
        struct.pack_into("<i",placed,off,dest-TRACK-off-4)
        masked.update(range(off,off+4))
        s = field["symbol"].removeprefix(".text.")
        print(off,s,hex(dest))
        if s not in a:
            need(s=={0x64df4a0:"_rjem_sdallocx",0x64dfb50:"memcmp",0x63f0a50:"_Unwind_Resume"}[dest],"extern")
            continue
        body,edges,_ = a[s]
        need((body,edges)==b[s][:2],"helper repeat")
        size = t.fde_extent(dest)
        diffs = None
        if size==len(body):
            cmp = elf.bp.compare(body,t.read(dest,size),elf.strip(edges))
            diffs = len(cmp["non_relocation_difference_offsets"])
        helpers[hex(dest)] = [len(body),size,len(edges),diffs]
    print("helpers (source,target,RELA,outside differences)",helpers)
    need(len(helpers)==7 and sum(v[-1]==0 for v in helpers.values())==3,"helpers")
    need(placed==raw and len(masked)==52,"tracker placement")
    f = frame(p,sym)
    g = node.frame(TRACK)
    need(f==frame(b[sym][2],sym),"tracker object frame")
    for k in ("range","cie","personality","lsda","types","sites","filters"):
        need(f[k]==g[k],k)
    need(f["cfa"]==g["cfa"]+bytes(4) and len(g["sites"])==6,"tracker CFA and LSDA")
    print("FDE",hex(g["fde"]),"CIE",g["cie"].hex(),"CFA",f["cfa"].hex(),g["cfa"].hex(),
          "LSDA",g["lsda"].hex(),g["sites"])
    for i in range(len(code)):
        bad = bytearray(raw)
        bad[i] ^= 1
        cmp = elf.bp.compare(code,bytes(bad),elf.strip(rel))
        need(cmp["relocation_qualified"]==(i in masked) and bad!=placed,"tracker mutation")
    for delta in (-1,1):
        need(t.read(TRACK+delta,len(code))!=placed,"tracker shift")
    print("tracker raw 1037, outside 1033/1033, placed 1085, mutations rejected 1085, shifts 2")
    return code,dict(start=TRACK,end=TRACK+len(code),symbol=sym,fde=g["fde"],
                     relocations=elf.resolve(rel,raw,TRACK),helpers=helpers,
                     source_body_sha256=elf.sha(code),target_body_sha256=elf.sha(raw),**result)


def debit(folder):
    """The single object defining split. Without local ThinLTO, units repeat private helpers."""
    found = []
    for p in sorted(folder.glob("*.o")):
        funcs = elf.functions(p.read_bytes())
        if "split" in funcs:
            found.append((*funcs["split"][:2],p))
    need(len(found)==1,"split objects")
    return found[0]


def main():
    t = elf.Target()
    node = uw.load_target()
    print("node #115",elf.TARGET_SHA256,"capstone",cs.__version__)
    a,b = [read_build(Path("work/debit-"+x),"track") for x in "ab"]
    (code,rel,first),(again,links_b,second) = [debit(Path("work/debit-"+x)/"debit") for x in "ab"]
    paths = [first,second]
    need((code,rel)==(again,links_b) and len(code)==919,"builds")
    local = elf.bp.compare(a["split"][0], t.read(VA,919), elf.strip(a["split"][1]))
    print("with local ThinLTO", len(a["split"][0]), "bytes, outside differences",
          local["non_relocation_difference_offsets"])
    need(t.fde_extent(VA)==919,"extent")
    raw = t.read(VA,919)
    print("source",code.hex())
    print("target",raw.hex())
    callers = []
    for start,site in [(0x555ad20,0x555bb39),(0x555bee0,0x555ccf9)]:
        end = start+t.fde_extent(start)
        i = next(i for i in MD.disasm(t.read(start,end-start),start) if i.address>=site)
        need(i.address==site and i.bytes[0]==0xe8 and i.operands[0].imm==VA,"caller")
        print("caller",hex(start),hex(end),hex(site),i.bytes.hex())
        callers.append((start,end,site))
    sec = t.secs[".rela.dyn"]
    links = {a:b for a,k,b in struct.iter_unpack("<QQq",elf.rodata(t,sec["addr"],sec["size"])) if k==8}
    for slot,callee in [(0x64e4ea8,0x4524e40),(0x64e4eb0,0x3d4e900),(0x64df830,0x1680c10)]:
        need(links[slot]==callee,"slot")
        print("slot",hex(slot),hex(callee))
    for v,name,line,col in [(0x6487478,b"l1/src/qtys/impl_wei.rs",6,1),
                            (0x6487460,b"l1/src/qtys/mod.rs",835,1),
                            (0x6476690,b"l1/src/spot_clearinghouse/types.rs",159,50)]:
        need(elf.rodata(t,links[v],len(name))==name,"filename")
        need(elf.rodata(t,v+8,16)==struct.pack("<QII",len(name),line,col),"line")
        print("location",hex(v),name,line,col)
    result, fields = compare(code,rel,raw)
    print("equal outside relocations",result["equal_non_relocation_bytes"],"of",result["non_relocation_bytes"])
    for r in fields:
        print(r["offset"],r["symbol"],hex(r["target"]))
    fa,fb = [frame(p,"split") for p in paths]
    ft = node.frame(VA)
    need(fa==fb and uw.cause(fa,ft) in ("equal","padding"),"unwind")
    print("FDE",hex(ft["fde"]),"CIE",ft["cie"].hex(),"CFA",fa["cfa"].hex(),ft["cfa"].hex(),uw.cause(fa,ft))
    masked = {r["offset"]+i for r in rel for i in range(4)}
    for bit in range(8*len(raw)):
        bad = bytearray(raw)
        bad[bit//8] ^= 1 << bit % 8
        try:
            compare(code,rel,bytes(bad))
        except ValueError:
            continue
        raise ValueError(f"control escaped at bit {bit}")
    for shift in (-1,1):
        need(t.read(VA+shift,919)!=raw,"shift")
    print("mutations rejected",8*len(raw),"relocated bytes",len(masked),"shifts 2")
    r = dict(target="node115",sha256=elf.TARGET_SHA256,records=[dict(
             start=VA,end=VA+919,fde=ft["fde"],symbol="split",size=len(code),source_offset=0,
             source_body_sha256=elf.sha(code),target_body_sha256=elf.sha(raw),relocations=fields)],
             callers=callers)
    body,r["tracker"] = tracker(t,node,a,b)
    for name,blob in [("bodies.bin",code),("tracker.bin",body),("records.json",(json.dumps(r,indent=2, sort_keys=True)+"\n").encode())]:
        if sys.argv[1:]==["--write"]:
            (HERE/name).write_bytes(blob)
        else:
            need((HERE/name).read_bytes()==blob,name)


if __name__=="__main__":
    main()
