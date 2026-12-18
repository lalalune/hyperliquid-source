"""Verify the complete split object and observed control flow in node #115."""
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
JUMPS = [(119,141),(123,147),(134,168),(136,720),(145,125),(150,685),(162,720),
         (180,767),(193,213),(228,407),(241,780),(259,411),(390,885),(403,416),
         (405,434),(414,434),(460,615),(582,838),(595,615),(658,798),(714,168),
         (761,186),(787,416),(793,434),(833,664),(874,597),(880,615),(914,396)]
# Source begin, exclusive end, target minus source offset. For diagnosis only.
REGIONS = [(0,106,0),(131,212,16),(286,384,16),(389,444,27),
           (467,658,27),(693,788,-8),(788,909,10)]
MD = cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
MD.detail = True


def decode(body):
    ins = list(MD.disasm(body,0))
    need(sum(i.size for i in ins)==len(body),"instruction extent")
    starts = {i.address for i in ins}
    jumps = [(i.address,i.operands[0].imm) for i in ins if i.group(cs.CS_GRP_JUMP)]
    need(all(b in starts for a,b in jumps),"branch target")
    return ins,jumps


def compare(code, rel, raw):
    src, sj = decode(code)
    dst, tj = decode(raw)
    need(tj==JUMPS and len(sj)==24,"branches")
    rows = []
    for seq in (src,dst):
        rows.append([i for i in seq if i.mnemonic=="call" or "rip" in i.op_str])
    references = []
    for a,b,r,dest in zip(*rows,rel,DEST,strict=True):
        off = a.address+(a.disp_offset or a.imm_offset)
        target = b.address+(b.disp_offset or b.imm_offset)
        need(off==r["offset"] and r["width"]==4 and r["addend"]==-4,"field")
        need(code[off:off+4]==bytes(4) and a.bytes[:-4]==b.bytes[:-4],"operation")
        need(VA+target+4+struct.unpack_from("<i",raw,target)[0]==dest,"destination")
        if dest in NAMES:
            need(NAMES[dest] in r["symbol"] and b.mnemonic=="call","call")
            need(r["kind"]==(9 if "rip" in b.op_str else 4),"call relocation")
        else:
            need(b.mnemonic=="lea" and r["kind"]==2 and ".data.rel.ro" in r["symbol"],"location")
        references.append(dict(**r,target_offset=target,destination=dest))
    # Both operands of each direct comparison must have the same instruction
    # boundaries and encoding. Branch edges and external operands are checked
    # separately, including all bytes of each displacement.
    blocks = []
    for lo,hi,shift in REGIONS:
        left = [i for i in src if lo<=i.address<hi]
        right = [i for i in dst if lo+shift<=i.address<hi+shift]
        need(left[0].address==lo and left[-1].address+left[-1].size==hi,"boundary")
        for a,b in zip(left,right,strict=True):
            need(a.address+shift==b.address and a.size==b.size,"paired starts")
            if a.mnemonic=="call" or "rip" in a.op_str:
                continue
            if a.group(cs.CS_GRP_JUMP):
                need(a.bytes[:a.imm_offset]==b.bytes[:b.imm_offset],"condition")
            else:
                if a.address in (140,143,716,719):
                    op = "mov" if a.address in (140,716) else "add"
                    pair = ("r15","rbx") if op=="mov" else ("rbx","r15")
                    need(a.mnemonic==b.mnemonic==op and (a.op_str,b.op_str)==tuple("r13, "+v for v in pair),"commuted sum")
                else:
                    need(a.bytes==b.bytes,"operand")
        blocks.append((lo,hi,shift,len(left)))
    # The unpaired cap and signed-fee decisions are independent target checks.
    checks = [
        "lea rcx, [rbx + r13]", "cmp rcx, r15", "setbe al", "cmp rcx, rbx",
        "jb 0x8d", "test al, al", "je 0x93", "mov r15, r13",
        "test rax, rax", "je 0x197", "or rcx, rax", "js 0x30c",
        "cmp byte ptr [rsi], 0", "je 0x19b", "cmovg r13, rax",
        "cmp r15, r13", "cmovb r13, r15", "cmp dword ptr [rsp + 0x10], 1"]
    it = iter(dst)
    points = []
    for op in checks:
        i = next((i for i in it if i.mnemonic+" "+i.op_str==op),None)
        need(i is not None,op)
        points.append(i.address)
    return references,sj,blocks,points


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


def main():
    t = elf.Target()
    node = uw.load_target()
    print("node #115",elf.TARGET_SHA256,"capstone",cs.__version__)
    a,b = [read_build(Path("work/debit-"+x),"track") for x in "ab"]
    paths = [build["split"][2] for build in (a,b)]
    code,rel = a["split"][:2]
    need((code,rel)==b["split"][:2] and len(code)==909,"builds")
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
    fields,branches,blocks,points = compare(code,rel,raw)
    print("paired regions",blocks,"diagnostic bytes",sum(b-a for a,b,_,_ in blocks))
    print("target checks",points)
    print("target jumps",JUMPS)
    print("source jumps",branches)
    for r in fields:
        print(r["offset"],r["target_offset"],r["symbol"],hex(r["destination"]))
    fa,fb = [frame(p,"split") for p in paths]
    ft = node.frame(VA)
    need(fa==fb and fa["range"]==909 and ft["range"]==919,"frames")
    need(all(fa[k]==ft[k] for k in ("cie","personality","lsda","sites")),"unwind")
    prefix = fa["cfa"].index(bytes.fromhex("037602"))
    need(fa["cfa"][:prefix]==ft["cfa"][:prefix] and ft["cfa"][prefix:prefix+3]==bytes.fromhex("039102")
         and fa["cfa"][prefix+3:]==ft["cfa"][prefix+3:]+bytes(4),"CFA")
    print("FDE",hex(ft["fde"]),"CIE",ft["cie"].hex(),"CFA",fa["cfa"].hex(),ft["cfa"].hex())
    instructions = {i.address:i for i in decode(raw)[0]}
    controls = [r["target_offset"] for r in fields]+[a+instructions[a].imm_offset for a,b in JUMPS]+[106,168,241,286,444,615,899]
    for off in controls:
        bad = bytearray(raw)
        bad[off]^=1
        try:
            compare(code,rel,bytes(bad))
        except (ValueError,cs.CsError):
            continue
        raise ValueError(f"control escaped at {off}")
    for shift in (-1,1):
        need(t.read(VA+shift,919)!=raw,"shift")
    print("mutations rejected",len(controls),"shifts 2")
    r = dict(target="node115",sha256=elf.TARGET_SHA256,start=VA,end=VA+919,fde=ft["fde"],
             symbol="split",source_length=len(code),source_body_sha256=elf.sha(code),
             target_body_sha256=elf.sha(raw),callers=callers,fields=fields,
             source_jumps=branches,target_jumps=JUMPS,diagnostic_regions=blocks,controls=controls)
    body,r["tracker"] = tracker(t,node,a,b)
    for name,blob in [("bodies.bin",code),("tracker.bin",body),("records.json",(json.dumps(r,indent=2)+"\n").encode())]:
        if sys.argv[1:]==["--write"]:
            (HERE/name).write_bytes(blob)
        else:
            need((HERE/name).read_bytes()==blob,name)


if __name__=="__main__":
    main()
