"""Check #115 spot key splits against two complete Rust monomorphizations."""
import json
from pathlib import Path
import struct
import sys

import capstone as cs

sys.path.insert(0, "research/work-items/RE-007-risk-margin-bin")
from check import elf, frame, need, uw, read_build

HERE = Path(__file__).resolve().parent
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True
PAIRS = [
    (0x3ceb880, "split", 0x3bfa110, 0x3bfa13e, 0x3dd4200, 0x3cefdb0),
    (0x3cebeb0, "split_b", 0x3674a40, 0x3674a60, 0x3db76c0, 0x3ceff80),
]
# Byte offsets of observed external operands, not masks. Pair by role.
OFF = [88,120,572,579,590,630,759,943,1015,1119,1144,1266,1358,1458,1464,1479,1554,1562,1568]
SOURCE = [81,122,540,547,558,598,1159,1332,1415,816,842,965,1058,1515,1521,1537,1613,1621,1627]
ROLE = ["split_off","calc_split_length",".rodata",".data.rel.ro","panic_fmt",
        "from_iter","dying_next","from_iter","dying_next","handle_error","_rjem_malloc",
        "memcpy","memcpy",".data.rel.ro","unwrap_failed","handle_error","drop_in_place",
        "_Unwind_Resume","panic_in_cleanup"]


def decode(code, target):
    ins = list(MD.disasm(code,0))
    need(sum(i.size for i in ins)==len(code),"decode")
    ops = {i.address:(i.mnemonic,i.op_str) for i in ins}
    branches = [(i.address,i.operands[0].imm) for i in ins if i.group(cs.CS_GRP_JUMP)]
    need(all(b in ops for a,b in branches),"branch destinations")
    points = [234,274,298,350,354,530,553,802,806] if target else [200,242,266,324,328,498,521,1203,1207]
    checks = ["jge","cmovl","setl","cmp","ja","cmovl","setl","cmp","ja" if target else "jae"]
    need([ops[p][0] for p in points]==checks,"signed partition and thresholds")
    need([ops[points[j]][1] for j in (1,2,5,6)]==["rdx, r8","r12b"]*2,"search registers")
    need(ops[points[3]][1]=="rax, 0x1f" and
         ops[points[7]][1]==("r13, 0x1f" if target else "r13, 0x20"),"thresholds")
    ext = {i.address+(i.disp_offset or i.imm_offset):i for i in ins
           if i.mnemonic=="call" or "rip" in i.op_str}
    need(sorted(ext)==(OFF if target else sorted(SOURCE+[660])),"external operands")
    return ext,branches


def pair(raw,va,dest,body,rel):
    target,jumps = decode(raw,True)
    src,sj = decode(body,False)
    r = {x["offset"]:x for x in rel}
    need(sorted(r)==sorted(src) and "_rjem_sdallocx" in r[660]["symbol"],"extra free")
    fields = []
    for a,b,name,d in zip(SOURCE,OFF,ROLE,dest,strict=True):
        x,y = src[a],target[b]
        need(x.mnemonic==y.mnemonic and x.bytes[:-4]==y.bytes[:-4],"encoding")
        need(name in r[a]["symbol"] and r[a]["width"]==4 and r[a]["addend"]==-4,"role")
        need(r[a]["kind"]==(2 if y.mnemonic=="lea" else 9 if "rip" in y.op_str else 4),"kind")
        need(va+b+4+struct.unpack_from("<i",raw,b)[0]==d,"destination")
        fields.append(dict(**r[a],target_offset=b,destination=d))
    return fields,jumps,sj


def main():
    t=elf.Target()
    n=uw.load_target()
    print("node #115",elf.TARGET_SHA256,"capstone",cs.__version__)
    a,b=[read_build(Path("work/refresh-"+x),"split") for x in "ab"]
    shared=a["split"][0]
    print("object",shared.hex())
    records=[]
    seen=[]
    for va,sym,caller,site,collect,drop in PAIRS:
        body,rel,p=a[sym]
        need(body==shared and len(body)==1631 and (body,rel)==b[sym][:2],"repeat")
        need(t.fde_extent(va)==1572,"extent")
        raw=t.read(va,1572)
        print(sym,hex(va),hex(va+len(raw)),raw.hex())
        seen.append(raw)
        length=t.fde_extent(caller)
        i=next(i for i in MD.disasm(t.read(caller,length),caller) if i.address>=site)
        need(i.address==site and i.bytes[0]==0xe8 and i.operands[0].imm==va,"caller")
        print("caller",hex(caller),length,hex(site),i.bytes.hex())
        dest=[0x3536a70,0x35357f0,0x7bc540,0x6478190,0x64df6b8,collect,0x390e190,
              collect,0x390e190,0x64df498,0x64df480,0x64df508,0x64df508,0x646eba8,
              0x64df830,0x64df498,drop,0x63f0a50,0x64df4c0]
        fields,jumps,sj=pair(raw,va,dest,body,rel)
        helpers={}
        for row in fields:
            s=row["symbol"].removeprefix(".text.")
            if s not in a:
                continue
            c,e,_=a[s]
            need((c,e)==b[s][:2],"helper repeat")
            addr=row["destination"]
            size=t.fde_extent(addr)
            diff=None
            if size==len(c):
                result=elf.bp.compare(c,t.read(addr,size),elf.strip(e))
                diff=len(result["non_relocation_difference_offsets"])
            helpers[hex(addr)]=[len(c),size,len(e),diff]
        need(len(helpers)==5 and all(helpers[k][-1]==0 for k in ("0x35357f0","0x390e190")),"helpers")
        print("helpers object/target/RELA/differences",helpers)
        fo=frame(p,sym)
        ft=n.frame(va)
        need(fo==frame(b[sym][2],sym) and fo["range"]==1631 and ft["range"]==1572,"frames")
        need(len(fo["sites"])==9 and len(ft["sites"])==8,"LSDA")
        for k in ("cie","cfa","lsda"):
            print(k,fo[k].hex(),ft[k].hex())
        print("sites",fo["sites"],ft["sites"])
        for off in OFF+[234,274,298,354,530,553,806]:
            bad=bytearray(raw)
            bad[off]^=1
            try:
                pair(bytes(bad),va,dest,body,rel)
            except (ValueError,cs.CsError):
                continue
            raise ValueError(off)
        for shift in (-1,1):
            need(t.read(va+shift,1572)!=raw,"shift")
        print("rejected 26 mutations, 2 shifts")
        records.append(dict(start=va,end=va+1572,fde=ft["fde"],caller=caller,site=site,symbol=sym,
                            target_body_sha256=elf.sha(raw),source_body_sha256=elf.sha(body),
                            source_length=len(body),fields=fields,unpaired=next(x for x in rel if x["offset"]==660),
                            target_jumps=jumps,source_jumps=sj,helpers=helpers))
    changes=[i for i,(x,y) in enumerate(zip(*seen,strict=True)) if x!=y]
    need(len(changes)==40 and all(any(b<=i<b+4 for b in OFF) for i in changes),"target twins")
    print("target twin differences",changes)
    doc=dict(target="node115",sha256=elf.TARGET_SHA256,records=records)
    for name,data in [("bodies.bin",shared),("records.json",(json.dumps(doc,indent=2, sort_keys=True)+"\n").encode())]:
        if sys.argv[1:]==["--write"]:
            (HERE/name).write_bytes(data)
        else:
            need((HERE/name).read_bytes()==data,name)


if __name__=="__main__":
    main()
