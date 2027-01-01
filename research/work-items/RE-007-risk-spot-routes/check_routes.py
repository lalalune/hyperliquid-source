"""Static #115 comparison. No node execution, placement or normalization."""
import argparse
import json
from pathlib import Path
import struct
import sys

import capstone as cs

sys.path[:0] = ["tools", "research/work-items/RE-007-node115-risk-question-entry"]
import verify as elf
import unwind_compare_115 as uw

HERE = Path(__file__).resolve().parent
ROWS = [
    ("wide", "w", 0x5af0760, 0x558bb80, (0x555f0d0, 0x55604b2), (0x55f8b70, 0x55f8e35)),
    ("short", "s", 0x5af0be0, 0x5591ce0, (0x555d440, 0x555e822), (0x55f9290, 0x55f9555)),
    ("wide_plain", "wp", 0x5af1060, 0x558cc90, (0x5864060, 0x5864143), (0x5939610, 0x5939972)),
    ("short_plain", "sp", 0x5af14e0, 0x5590380, (0x58672e0, 0x58673c3), (0x5939bb0, 0x5939f12)),
]
SLOTS = {0x64e4ea8: 0x4524e40, 0x64df620: 0x1680cbf, 0x64df4c0: 0x1680cab, 0x64df4a0: 0x635de30}
BRANCHES = [(0x47,0x87),(0x81,0x204),(0x9b,0x431),(0x255,0x89),(0x25f,0x277),
            (0x285,0x29c),(0x29a,0x29f),(0x381,0x3ca),(0x3c8,0x426),(0x42c,0x1ef)]
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def need(ok, why):
    if not ok:
        raise ValueError(why)


def data(t):
    s=t.secs[".rela.dyn"]
    links={a:b for a,k,b in struct.iter_unpack("<QQq",elf.rodata(t,s["addr"],s["size"])) if k==8}
    for slot,addr in SLOTS.items():
        need(links[slot]==addr,"GOT")
        print("GOT",hex(slot),hex(addr))
    for addr,line,col in [(0x64bc818,637,28),(0x64bc800,626,41),(0x64bc590,590,25)]:
        name=b"l1/src/spot_meta.rs" if line==590 else b"l1/src/spot_clearinghouse/cl_trait.rs"
        need(elf.rodata(t,links[addr],len(name))==name,"source path")
        need(struct.unpack("<QII",elf.rodata(t,addr+8,16))==(len(name),line,col),"location")
        print("Location",hex(addr),hex(links[addr]),name,line,col)


def decode(body):
    ins=list(MD.disasm(body,0))
    need(sum(i.size for i in ins)==len(body),"decode")
    return ins


def branches(ins):
    starts={i.address for i in ins}
    out=[(i.address,i.operands[0].imm) for i in ins if i.group(cs.CS_GRP_JUMP)]
    need(all(b in starts for _,b in out),"internal jump")
    return out


def projection(ins,short):
    # Operand checks shared by the object and the linked functions.
    patterns=["cmp qword ptr [r12], 0","js ","cmp rcx, 3","jne ","xor eax, eax",
              "mov rdi, qword ptr [rbp + 0x28]","mov rsi, qword ptr [r14 + 0xa0]",
              "cmp rdi, rsi","jae ","movzx eax, byte ptr [rbp + 0x30]","shl rdi, 5",
              "add rdi, qword ptr [r14 + 0x98]","xor eax, 1","mov r8, qword ptr [rdi + rax*8]",
              "cmp ecx, 2","je ","cmp eax, 0x1a3","jne ","mov byte ptr [r14 + 0x7bc], 0",
              "add r14, "+("0xb78" if short else "0x16e8"),"mov edi, 9","mov cl, 0xc",
              "mov ax, 0xf1","mov word ptr [rbx], ax","mov byte ptr [rbx + 2], cl"]
    it=iter(ins)
    result=[]
    for p in patterns:
        for i in it:
            text=i.mnemonic+" "+i.op_str
            if text==p or (p.endswith(" ") and text.startswith(p)):
                result.append((i.address,text))
                break
        else:
            raise ValueError(p)
    return result


def destinations(row):
    name,sfx,va,ordinary,*_=row
    pre,plan,adjust=(0x547e210,0x547d910,0x5573d40) if sfx[0]=="s" else (0x547ddf0,0x547d430,0x55746e0)
    return [pre,plan,0x64bc818,ordinary,adjust,0x51d3200,0x64bc800,0x64e4ea8,0x64bc590,
            0x64df620,0x562da70,0x63f0a50,0x64df4c0,0x5b0dc30,0x63f0a50]


def edges(ins,row):
    out=[]
    for i in ins:
        if i.mnemonic=="call" and i.operands[0].type==cs.CS_OP_IMM:
            off=i.address+i.imm_offset
            dest=row[2]+i.address+i.size+struct.unpack("<i",i.bytes[-4:])[0]
        elif "rip" in i.op_str:
            off=i.address+i.disp_offset
            dest=row[2]+i.address+i.size+i.disp
        else:
            continue
        out.append((off,dest))
    need([d for _,d in out]==destinations(row),"edge")
    return out


def sites(f):
    return dict(cfa=f["cfa"].hex(),lsda=f["lsda"].hex(),sites=f["sites"],personality=f["personality"])


def obj_frame(obj,name):
    (_,section,off,size),=[r for r in obj.functions() if name in r[0]]
    f=obj.frame(section,off)
    need(f["range"]==size,"source frame")
    return f


def check(row,t,node,objs,builds,offset):
    name,sfx,va,_,*callers=row
    code,rel=builds[0][name]
    need((code,rel)==builds[1][name],"repeat")
    need(len(code)==(994 if sfx.endswith("p") else 1082),"object size")
    need(t.fde_extent(va)==1137,"target size")
    raw=t.read(va,1137)
    for start,site in callers:
        end=start+t.fde_extent(start)
        need(start<=site<end-4,"caller extent")
        it=MD.disasm(t.read(start,end-start),start)
        i=next(i for i in it if i.address>=site)
        need(i.address==site and i.bytes[0]==0xe8 and i.operands[0].imm==va,"caller")
        print("xref",hex(start),hex(end),hex(site),hex(va))
    src,dst=decode(code),decode(raw)
    refs=edges(dst,row)
    need(branches(dst)==BRANCHES,"target branches")
    a,b=[projection(ins,sfx.startswith("s")) for ins in (src,dst)]
    fields=[i.address+(i.disp_offset or i.imm_offset) for i in src if i.mnemonic=="call" or "rip" in i.op_str]
    need(fields==[r["offset"] for r in rel] and len(rel)==12,"fields")
    symbols=[r["symbol"] for r in rel]
    need([symbols[i] for i in [0,1,3,4,5,7,11]]==["pre_"+sfx[0],"plan_"+sfx[0],
         "ordinary_"+sfx,"adjust_"+sfx[0],"restrict","report","_Unwind_Resume"],"callee")
    need("panic_bounds_check" in symbols[9] and "Extras" in symbols[10],"cleanup")
    need(all(r["width"]==4 and r["addend"]==-4 for r in rel),"RELA")
    fa,fb=[obj_frame(o,name) for o in objs]
    ft=node.frame(va)
    need(fa==fb and ft["range"]==1137 and fa["personality"]==ft["personality"],"unwind")
    need(len(fa["sites"])==4 and ft["sites"]==[(47,73,1118,0),(120,811,0,0),
         (931,31,1088,0),(1073,13,1118,0),(1091,13,1112,1),(1104,33,0,0)],"LSDA")
    controls=0
    for off,_ in refs:
        bad=bytearray(raw)
        bad[off]^=1
        try:
            edges(decode(bytes(bad)),row)
        except ValueError:
            controls+=1
    for idx in (2,14,16,18,19,20,21,22):
        bad=bytearray(raw)
        i=next(i for i in dst if i.address==b[idx][0])
        bad[i.address+(i.disp_offset or i.imm_offset)]^=1
        try:
            projection(decode(bytes(bad)),sfx.startswith("s"))
        except ValueError:
            controls+=1
    need(controls==23,"mutation escaped")
    for d in (-1,1):
        need(t.read(va+d,1137)!=raw,"shift")
    print(name,hex(va),hex(ft["fde"]),"source",len(code),"target",len(raw),"controls",controls,"shifts 2")
    print("source",code.hex())
    print("target",raw.hex())
    print("paired checks",list(zip(a,b)))
    print("sites",fa["sites"],ft["sites"])
    return code,dict(start=va,end=va+1137,fde=ft["fde"],lsda_va=ft["lsda_va"],callers=callers,
        symbol=name,source_length=len(code),source_offset=offset,source_body_sha256=elf.sha(code),
        target_body_sha256=elf.sha(raw),source_fields=rel,target_references=refs,
        source_branches=branches(src),target_branches=BRANCHES,source_checks=a,target_checks=b,
        source_unwind=sites(fa),target_unwind=sites(ft))


def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--write",action="store_true")
    args=ap.parse_args()
    t=elf.Target()
    node=uw.load_target()
    print("node #115",elf.TARGET_SHA256,"capstone",cs.__version__)
    data(t)
    objects=[]
    for i in "ab":
        path, = Path("work/route-"+i).glob("route.route.*-cgu.0.rcgu.o")
        objects.append(path.read_bytes())
    builds=list(map(elf.functions,objects))
    objs=list(map(uw.Object,objects))
    payload=b""
    records=[]
    for row in ROWS:
        code,rec=check(row,t,node,objs,builds,len(payload))
        payload+=code
        records.append(rec)
    # Test the two layout axes independently, including each combined pair.
    for a,b,expected in [(0,1,[0x39f,0x3a0]),(2,3,[0x39f,0x3a0]),
                         (0,2,[13,416,428,440,452,460,468,469,476,501]),
                         (1,3,[13,416,428,440,452,460,468,469,476,501])]:
        left,right=records[a],records[b]
        offsets=[off for off,_ in left["target_references"]]
        need(offsets==[off for off,_ in right["target_references"]],"operand positions")
        fields={i for off in offsets for i in range(off,off+4)}
        x,y=[t.read(r["start"],1137) for r in (left,right)]
        diff=[i for i in range(len(x)) if x[i]!=y[i] and i not in fields]
        need(diff==expected,"target layout deltas")
        if b==a+1:
            u,v=[builds[0][r["symbol"]][0] for r in (left,right)]
            diff_src=[i for i in range(len(u)) if u[i]!=v[i]]
            need(len(diff_src)==2 and u[diff_src[0]:diff_src[0]+2]==bytes.fromhex("e816")
                 and v[diff_src[0]:diff_src[0]+2]==bytes.fromhex("780b"),"object state delta")
            print("state object",a,b,diff_src)
        print("target layout",a,b,diff)
    name=records[0]["source_fields"][10]["symbol"].removeprefix(".text.")
    need(all(r["source_fields"][10]["symbol"].removeprefix(".text.")==name for r in records),"shared cleanup")
    drop,fields=builds[0][name]
    need((drop,fields)==builds[1][name] and len(drop)==67 and t.fde_extent(0x5b0dc30)==67,"drop")
    va=0x5b0dc30
    raw=t.read(va,67)
    metrics=elf.bp.compare(drop,raw,elf.strip(fields))
    need(metrics["relocation_qualified"] and metrics["raw_equal_bytes"]==61,"drop comparison")
    need([r["offset"] for r in fields]==[30,61],"deallocation offsets")
    linked=bytearray(drop)
    for r in fields:
        need((r["width"],r["addend"],r["kind"],r["symbol"])==(4,-4,9,"_rjem_sdallocx"),"allocator")
        struct.pack_into("<i",linked,r["offset"],0x64df4a0-4-va-r["offset"])
    need(linked==raw,"allocator placement")
    for i in range(67):
        bad=bytearray(raw)
        bad[i]^=1
        need(bad!=linked and elf.bp.compare(drop,bytes(bad),elf.strip(fields))["relocation_qualified"]
             == any(r["offset"]<=i<r["offset"]+4 for r in fields),"drop control")
    fa,fb=[obj_frame(o,name) for o in objs]
    ft=node.frame(va)
    need(fa==fb and all(fa[k]==ft[k] for k in ("range","cfa","cie","personality","lsda","sites")),"drop frame")
    print("drop",name,drop.hex(),fields,raw.hex(),metrics)
    print("placed",linked.hex(),"CIE",ft["cie"].hex(),"CFA",ft["cfa"].hex(),"67 controls")
    result=dict(target="node115",sha256=elf.TARGET_SHA256,records=records)
    for name,blob in [("bodies.bin",payload),("records.json",(json.dumps(result,indent=2, sort_keys=True)+"\n").encode())]:
        path=HERE/name
        if args.write:
            path.write_bytes(blob)
        else:
            need(path.read_bytes()==blob,name)


if __name__=="__main__":
    main()
