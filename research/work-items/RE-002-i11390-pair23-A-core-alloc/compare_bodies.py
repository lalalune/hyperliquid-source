"""Check the whole source/target bodies. The --build mode extracts actual object data twice."""
import argparse
import json
import struct
import sys
from pathlib import Path
from elftools.elf.elffile import ELFFile
from families import HERE,SHA,Node,digest,compare,MD

sys.path.insert(0,"research/work-items/RE-002-clap-width-013")
from compare import relocations

VP={
    0x15a9c50:(0x63ff730,0x159d600,0x15ab130,0x15a9730,0x15a8900),
    0x174d9c0:(0x640e908,0x17457f0,0x174dd00,0x174d750,0x174ccc0),
    0x2aa31b0:(0x6446298,0x2a64e20,0x2aae2f0,0x2a9ded0,0x2a938c0),
}
PAIRS={0x4cccd80:0x4c329a0,0x4d12930:0x4c31a90}
QUEUE=0x2c8dca0
GOT={0x64dfd80:0x2e8a280,0x64df4a0:0x635de30,0x64df4c0:0x1680cab,
     0x64df480:0x6355830,0x64df490:0x141e251}

def targets(a):
    if a in VP:
        v,p,uri,dns,tcp=VP[a]
        return [0x64dfd80,uri,dns,tcp,uri,0x64dfd80,uri,0x64df4c0,uri,0x64dfd80,0x63f0a50,0x64df4c0]
    if a==QUEUE:
        return [0x64df4a0,0x2cce7a0,0x63f0a50,0x64df4c0]
    return [0x64df4a0,0x51dfbc0,0x64df4a0,0x51dda90,0x64df480,0x64df480,0x64df480,0x59d3350,
            0x64df568,0x64df568,0x64df508,0x64df568,0x64df508,0x913338,0x649a468,0x64df730,
            0x64df490,0x913518,0x649a5d0,0x64df730,0x64df490,0x4585c0,0x649a4e0,0x64df730,
            0x64df490,0x649a4f8,0x64df830,0x64df4a0,0x4de9140,0x64df4c0,0x4c2ba80,
            0x64df4c0,0x4c2ba80,PAIRS[a],0x63f0a50,0x64df4c0]

def extract(paths,needle):
    out=[]
    for path in sorted(paths):
        with path.open("rb") as f:
            obj=ELFFile(f)
            assert obj["e_machine"]=="EM_X86_64" and obj["e_type"]=="ET_REL"
            for sym in obj.get_section_by_name(".symtab").iter_symbols():
                if sym["st_info"]["type"]!="STT_FUNC" or not sym["st_size"] or needle not in sym.name:
                    continue
                section=obj.get_section(sym["st_shndx"])
                assert sym["st_value"]==0 and sym["st_size"]==section.data_size and section["sh_flags"]&4
                code=section.data()
                refs=list(relocations(obj,section.name))
                eh=obj.get_section_by_name(".eh_frame").data()
                offsets={r["offset"]:r["symbol"] for r in relocations(obj,".eh_frame")}
                i,=[k for k,v in offsets.items() if v==section.name]
                assert struct.unpack_from("<IB",eh,i+4)==(len(code),4)
                cfi=eh[i+13:i-4+struct.unpack_from("<I",eh,i-8)[0]]
                table=offsets[i+9]
                assert not obj.get_section_by_name(".rela"+table)
                lsda=obj.get_section_by_name(table).data()
                vtables=[]
                if "HttpConnector" in sym.name:
                    for sec in obj.iter_sections():
                        if not sec.name.startswith(".rela.data.rel.ro."):
                            continue
                        vt=sec.name[5:]
                        vr=list(relocations(obj,vt))
                        if any(r["symbol"]==sym.name for r in vr):
                            assert obj.get_section_by_name(vt).data()==struct.pack("<4Q",0,3744,8,0)
                            assert [(r["offset"],r["kind"],r["addend"]) for r in vr]==[(0,1,0),(24,1,0)]
                            assert vr[0]["symbol"]==sym.name and "HttpConnector" in vr[1]["symbol"]
                            vtables.append(vr)
                    assert len(vtables)==1
                out.append((code,dict(symbol=sym.name,source_body_sha256=digest(code),
                        relocations=refs,cfi=cfi.hex(),lsda=lsda.hex(),object_vtables=vtables)))
    result,=out
    return result

def build(root):
    pairs={
        "http":(root/"http-a/dns1",root/"http-a/dns2",
                "hl_poll_liballoc-*.hl_poll_liballoc.*.rcgu.o","163drop_in_place$LT$$LT$hyper..client..connect..http..HttpConnector"),
        "queue":(root/"queue-a",root/"queue-b","channels.channels.*.rcgu.o","ArcInner$LT$tokio..sync..mpsc..chan..Chan$LT$alloc..string..String"),
        "loader":(root/"paired-a",root/"paired-b","probe.probe.*.rcgu.o","9bulk_push"),
    }
    sources={}
    buf=bytearray()
    for name,(first,second,glob,needle) in pairs.items():
        data,row=extract(first.glob(glob),needle)
        assert first!=second and (data,row)==extract(second.glob(glob),needle)
        sources[name]=dict(row,offset=len(buf),length=len(data))
        buf.extend(data)
    return bytes(buf),sources

def metadata(node,raw,a,source):
    row=node.frames[a]
    i=row["fde"]
    eh=node.read(i,4+int.from_bytes(node.read(i,4,".eh_frame"),"little"),".eh_frame")
    assert eh[16]==4 and row["end"]==a+len(raw)
    assert eh[21:].rstrip(b"\0")==bytes.fromhex(source["cfi"]).rstrip(b"\0")
    ls=bytes.fromhex(source["lsda"])
    assert ls and node.read(row["lsda"],len(ls),".gcc_except_table")==ls
    if a in VP:
        va,poll,*_=VP[a]
        assert node.slots[va]==a and node.slots[va+24]==poll and poll in node.frames
        assert node.read(va+8,16,".data.rel.ro")==struct.pack("<QQ",3744,8)
        assert struct.unpack_from("<I",raw,10)[0]==0xe98
        return dict(slot=va,poll=poll,poll_size=len(node.body(poll)),layout=[3744,8],state_offset=0xe98)
    if a==QUEUE:
        assert struct.unpack_from("<Q",raw,36)[0]==2**63+1 and raw[85]==0x7e
        assert raw[112:124]==bytes.fromhex("4c8bb708030000be20030000")
        assert raw[170:173]==bytes.fromhex("ff6018") and raw[210:213]==bytes.fromhex("ff5018")
        return dict(payload_stride=(0x320-32)//32,block_size=0x320,next_pointer=0x308,indirect_slot=24)
    for x in (0x649a468,0x649a5d0,0x649a4e0,0x649a4f8):
        size,line,col=struct.unpack("<QII",node.read(x+8,16,".data.rel.ro"))
        assert node.read(node.slots[x],size,".rodata").endswith(b"library/alloc/src/collections/btree/node.rs")
    return dict(primary_row_stride=96,first_inner_stride=104,second_inner_stride=96)

def verify(node,buf,source,a):
    code=buf[source["offset"]:source["offset"]+source["length"]]
    assert digest(code)==source["source_body_sha256"]
    raw=node.body(a)
    assert len(raw)==len(code)
    rel=source["relocations"]
    result=compare(code,raw,rel)
    assert result["relocation_qualified"] and not result["raw_equal"]
    # Independently require every mask to coincide with the encoded operand.
    ins=list(MD.disasm(raw,a))
    assert ins[-1].address+ins[-1].size==a+len(raw)
    operands={i.address-a+i.size-4:i for i in ins if i.size>=5 and (i.imm_size==4 or i.disp_size==4)}
    offsets=[r["offset"] for r in rel]
    expected=targets(a)
    spans=list(zip([0]+[x+4 for x in offsets],offsets+[len(code)]))
    def accepts(candidate):
        return (len(candidate)==len(code) and all(code[l:r]==candidate[l:r] for l,r in spans)
            and all(a+x+4+struct.unpack_from("<i",candidate,x)[0]==dest
                    for x,dest in zip(offsets,expected,strict=True)))
    assert accepts(raw)
    bindings={}
    edges=[]
    for r,dest in zip(rel,expected,strict=True):
        x=r["offset"]
        assert r["addend"]==-4 and code[x:x+4]==bytes(4)
        assert bindings.setdefault(r["symbol"],dest)==dest
        op=operands[x]
        kind=r["kind"]
        if kind==4:
            assert op.mnemonic in ("jmp","call") and op.imm_size==4
            assert dest in node.frames or (dest==0x63f0a50 and r["symbol"]=="_Unwind_Resume")
        else:
            assert kind in (2,9) and op.disp_size==4 and "rip" in op.op_str
        if dest in GOT:
            assert node.slots[dest]==GOT[dest]
        edges.append(dict(offset=x,operand=op.op_str,destination=dest,relative=node.slots.get(dest)))
        bad=bytearray(raw)
        bad[x]^=1
        assert compare(code,bad,rel)["relocation_qualified"] and not accepts(bad)
    assert not any(accepts(b) for b in [raw[:-1],raw+b"\0",node.read(a+1,len(raw)),node.read(a-1,len(raw))])
    for i in range(len(raw)):
        bad=bytearray(raw)
        bad[i]^=1
        assert not accepts(bad)
    info=metadata(node,raw,a,source)
    print(hex(a),len(raw),"raw",result["raw_equal_bytes"],"fixed",result["equal_non_relocation_bytes"],
          "RELA",len(rel),"CFI and LSDA agree","rejected byte changes",len(raw),"redirects",len(rel))
    return dict(start=a,end=a+len(raw),target_body_sha256=digest(raw),frame=node.frames[a],
                source_body_sha256=digest(code),source_offset=source["offset"],relocations=rel,
                comparison=result,bindings=edges,layout=info)

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--build",type=Path)
    parser.add_argument("--write",action="store_true")
    args=parser.parse_args()
    assert __debug__ and (args.build or not args.write)
    path=HERE/"records.json"
    blob=HERE/"bodies.bin"
    node=Node()
    print("RE-002 #11390 Linux x86-64 node #115",SHA)
    if args.build:
        buf,sources=build(args.build)
    else:
        buf=blob.read_bytes()
        sources=json.loads(path.read_bytes())["sources"]
    assert sources["http"]["source_body_sha256"]=="f90dd2951ad9d5e6d2e720b5854f7dfb6ef6b6d2847b28b1745bfb59129065b6"
    assert sources["loader"]["source_body_sha256"]=="f39db60d1b496d1e338c97cf30ad8ba338eaa2968db59db734edbe0d47c7219c"
    rows=[verify(node,buf,sources[k],a) for k,group in (("http",VP),("queue",[QUEUE]),("loader",PAIRS)) for a in group]
    data=(json.dumps(dict(target_sha256=SHA,sources=sources,records=rows),sort_keys=True,indent=1)+"\n").encode()
    if args.write:
        path.write_bytes(data)
        blob.write_bytes(buf)
    else:
        assert path.read_bytes()==data and blob.read_bytes()==buf
    print("body archive",digest(buf),"records",digest(data))

if __name__=="__main__":
    main()
