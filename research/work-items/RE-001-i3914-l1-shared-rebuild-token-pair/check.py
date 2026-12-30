#!/usr/bin/env python3
"""Offline compiler comparison; captured node is read only, never executed."""
import argparse
import importlib.util
import io
from elftools.elf.elffile import ELFFile
import json
import struct
import sys
from pathlib import Path
import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
P = Path(__file__).resolve().parent
R = P.parents[2]
s = importlib.util.spec_from_file_location("prior", R / "research/work-items/RE-010-node115-l1-shared-hash-byte-matches/verify.py")
m = importlib.util.module_from_spec(s)
s.loader.exec_module(m)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
# Compiler symbol identifies the payload. Sizes disambiguate two write_named monomorphs.
WINDOWS = [("event-triple",0x41d4eb0,"write_named",327),
           ("unsigned-element",0x41d2670,"serialize_element",316),
           ("token-pair",0x41d4b30,"write_named",313),
           ("token-spec",0x3c453f0,"TokenSpec",357),
           ("tuple-end",0x41d3f60,"SerializeTuple",1444)]
DEST = {"rmp::encode::write_array_len":0x3d50270,
        "rmp::encode::uint::write_uint":0x3d517e0,
        "_rjem_sdallocx":0x635de30, "_Unwind_Resume":0x63f0a50}

def call_name(sym):
    if "serialize_element" in sym:return 0x41d2670
    if "SerializeTuple" in sym and sym.endswith("::end"):return 0x41d3f60
    return DEST[sym]

def qualify(image,start,end,body,rels,ext):
    m.need(ext.get(start)==end,"FDE boundary")
    m.need(len(body)==end-start,"extent mismatch")
    row=m.bp.compare(body,image.read(start,end-start),rels)
    m.need(row["relocation_qualified"],"non-relocation mismatch")
    destinations=[]
    for r in rels:
        m.need(r["width"]==4 and r["addend"]==-4 and r["kind"] in (4,9),"relocation shape")
        at=start+r["offset"]
        dest=at+4+struct.unpack("<i",image.read(at,4))[0]
        resolved=image.relative.get(dest) if r["kind"]==9 else dest
        m.need(resolved==call_name(r["symbol"]),"call destination")
        destinations.append({"offset":r["offset"],"symbol":r["symbol"],"operand_target":hex(dest),"resolved":hex(resolved)})
    return row,destinations

def instructions(image,start,end):
    ins=list(md.disasm(image.read(start,end-start),start))
    m.need(sum(i.size for i in ins)==end-start,"incomplete decode")
    boundaries={i.address for i in ins}
    calls=[]; branches=[]
    for i in ins:
        if i.group(capstone.CS_GRP_JUMP):
            m.need(i.operands[0].type==X86_OP_IMM,"indirect branch")
            dest=i.operands[0].imm
            m.need(dest in boundaries,"branch outside decoded CFG")
            branches.append([hex(i.address),hex(dest)])
        if i.mnemonic=="call":
            op=i.operands[0]
            if op.type==X86_OP_IMM: calls.append({"site":hex(i.address),"direct":hex(op.imm)})
            else:
                m.need(op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP,"unknown call")
                slot=i.address+i.size+op.mem.disp
                m.need(slot in image.relative or slot in image.imported, "unresolved slot")
                calls.append({"site":hex(i.address),"slot":hex(slot),"resolved":hex(image.relative[slot]) if slot in image.relative else "imported (not closed)"})
    return ins,calls,branches

def candidates(directory):
    result={}
    for path in sorted((directory/"release/deps").glob("token_pair*.rcgu.o")):
        for name,body,rels in m.functions(path):
            for key,_,pattern,size in WINDOWS:
                if pattern in name and len(body)==size:
                    value=(body,rels)
                    m.need(key not in result or result[key]==value,"ambiguous compiler candidate")
                    result[key]=value
    m.need(set(result)=={w[0] for w in WINDOWS},"missing compiler candidate")
    return result

def main():
    ap=argparse.ArgumentParser();ap.add_argument("--objects",type=Path);ap.add_argument("--write",action="store_true");args=ap.parse_args()
    image=m.Image((R/"artifacts/node/115/hl-node").read_bytes())
    ext={f["start"]:f["end"] for f in m.eh_frame_records(image.data,image.sections)[1]}
    elf=ELFFile(io.BytesIO(image.data))
    imports={}
    for sec in elf.iter_sections():
        if sec.header.sh_type=="SHT_RELA":
            symbols=elf.get_section(sec.header.sh_link)
            for rel in sec.iter_relocations():
                if rel.entry.r_info_sym:
                    imports[rel.entry.r_offset]=symbols.get_symbol(rel.entry.r_info_sym).name
    plt=image.read(0x63f0a50,6)
    m.need(plt[:2]==b"\xff\x25","unwind PLT opcode")
    slot=0x63f0a56+struct.unpack("<i",plt[2:])[0]
    m.need(imports.get(slot)=="_Unwind_Resume","unwind PLT import")
    old=None if args.write else json.loads((P/"records.json").read_text(encoding="utf-8"))
    built=candidates(args.objects) if args.objects else {r["id"]:(bytes.fromhex(r["source_hex"]),r["relocations"]) for r in old["windows"]}
    rows=[];asm=[]
    for key,start,_,_ in WINDOWS:
        body,rels=built[key];end=ext[start];target=image.read(start,end-start)
        ins,calls,branches=instructions(image,start,end)
        row={"id":key,"start":hex(start),"end":hex(end),"target_size":len(target),"target_sha256":m.sha(target),"source_size":len(body),"source_sha256":m.sha(body),"source_hex":body.hex(),"relocations":rels,"target_calls":calls,"local_branches":branches}
        if len(body)==len(target):
            comparison,dests=qualify(image,start,end,body,rels,ext)
            row.update(status="relocation-qualified",comparison=comparison,destinations=dests)
        else:row.update(status="extent-mismatch")
        rows.append(row)
        asm.append("\n"+key+" target ELF VA\n"+"\n".join(f"{i.address:x} {i.bytes.hex():24} {i.mnemonic} {i.op_str}".rstrip() for i in ins))
        print(f"{key}: target={len(target)} source={len(body)} {row.get("status")}")
    xrefs=[]
    for start,wanted in [(0x38d2ce0,0x41d4b30),(0x38d3100,0x41d4eb0)]:
        found=[hex(i.address) for i in md.disasm(image.read(start,ext[start]-start),start) if i.mnemonic=="call" and i.operands[0].type==X86_OP_IMM and i.operands[0].imm==wanted]
        m.need(len(found)==1,"caller xref")
        xrefs.append({"caller":hex(start),"callee":hex(wanted),"sites":found})
    doc={"target_sha256":m.SHA256,"coordinate_system":"ELF linked virtual address","windows":rows,"bounded_caller_xrefs":xrefs,"unwind_import":{"plt":"0x63f0a50","slot":hex(slot),"symbol":imports[slot]}}
    if args.write:
        (P/"records.json").write_text(json.dumps(doc,indent=2)+"\n", encoding="utf-8")
        (P/"observations.asm").write_text("\n".join(asm)+"\n", encoding="utf-8")
    else:m.need(doc==old,"record reproduction")
    start=0x41d4eb0;end=ext[start];body,rels=built["event-triple"]
    m.rejected(lambda:qualify(image,start,end,bytes([body[0]^1])+body[1:],rels,ext),"non-relocation")
    m.rejected(lambda:qualify(image,start,end,body,rels[1:],ext),"non-relocation")
    m.rejected(lambda:qualify(image,start,end,body+b"\x90",rels,ext),"extent")
    m.rejected(lambda:qualify(image,start,end+1,body,rels,ext),"FDE")
    bad=[dict(r) for r in rels];bad[0]["symbol"]="rmp::encode::uint::write_uint"
    m.rejected(lambda:qualify(image,start,end,body,bad,ext),"call destination")
    m.rejected(lambda:m.Image(image.data[:-1]),"target digest")
    print("PASS: 2 relocation-qualified FDEs (643 bytes), 3 extent mismatches retained; 6 negative controls rejected")
if __name__=="__main__":main()
