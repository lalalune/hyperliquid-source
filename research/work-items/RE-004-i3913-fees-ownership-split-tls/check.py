#!/usr/bin/env python3
"""Static #115 ELF/FDE/CFG evidence only. Never loads or executes target code."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import capstone
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BOUNDS = {0x3b91980:0x3b91a28, 0x3b88a60:0x3b88f90,
          0x3b90170:0x3b9034b, 0x3f143a0:0x3f1457a,
          0x371fb10:0x371fdae, 0x35c6260:0x35c63ed,
          0x3ebfdb0:0x3ec0251}
# These exact operands bind the semantic statements independently of body hashes.
FACTS = {
 0x3b91991:("mov","r12, 0xfffffffffffffb78"),
 0x3b91998:("mov","rdx, qword ptr fs:[r12]"),
 0x3b919a0:("je","0x3b919a7"),
 0x3b919a5:("jmp","0x3b919d3"),
 0x3b919ba:("mov","rdx, qword ptr fs:[r12]"),
 0x3b919c2:("je","0x3b919ea"),
 0x3b919c4:("cmp","qword ptr [rdx + 0x110], rax"),
 0x3b919cb:("jne","0x3b91a18"),
 0x3b919d3:("call","0x3b88a60"),
 0x3b919d8:("mov","rax, rbx"),
 0x3b919ef:("mov","edx, 0xc8"),
 0x3b91a11:("call","0x3f143a0"),
 0x3b91a21:("call","0x3b90170"),
 0x3b88b8d:("mov","qword ptr [rax + rsi], rbx"),
 0x3b88b96:("mov","qword ptr [rax + rsi + 8], r15"),
 0x3b88c7d:("xor","edx, edx"),
 0x3b88c82:("call","0x3ebfdb0"),
 0x371fb3f:("mov","byte ptr [rbx + 0x80], 2"),
 0x371fbb0:("mov","edx, 1"),
 0x371fbb8:("call","0x3ebfdb0"),
 0x35c62f8:("call","0x3ebfdb0"),
 0x3ebfefa:("call","0x3876290"),
 0x3ebffa2:("test","dl, dl"),
 0x3ec0157:("call","0x3b91980"),
 0x3ec01ec:("cmp","dword ptr [rax], 2"),
 0x3ec01f1:("mov","rsi, qword ptr [rax + 8]"),
 0x3ec01f5:("test","rsi, rsi"),
 0x3ec01fa:("mov","rdi, qword ptr [rax + 0x10]"),
 0x3ec01fe:("xor","edx, edx"),
}
LOCS = [0x6486948,0x6474538,0x6486960,0x64bd860,0x6465548]
RAW_RANGES = [(0x3b91980,0x3b91a28),(0x3b88b86,0x3b88b9b),
              (0x3b88c78,0x3b88c87),(0x371fb38,0x371fb4f),
              (0x371fbb0,0x371fbbd),(0x3ec01cc,0x3ec0209)]

def digest(b): return hashlib.sha256(b).hexdigest()

def require(ok, why):
    if not ok: raise ValueError(why)

def collect(path):
    image=path.read_bytes()
    require(digest(image)==SHA,"target digest")
    elf=ELFFile(io.BytesIO(image))
    sections=[s for s in elf.iter_sections() if s["sh_type"] != "SHT_NOBITS"]
    def read(a,n):
        for s in sections:
            if s["sh_addr"] <= a and a+n <= s["sh_addr"]+s["sh_size"]:
                off=s["sh_offset"]+a-s["sh_addr"]
                return image[off:off+n]
        raise ValueError("unmapped VA")
    fdes={x["initial_location"]:x["initial_location"]+x["address_range"]
          for x in elf.get_dwarf_info().EH_CFI_entries() if isinstance(x,FDE)}
    rela={r["r_offset"]:r for r in elf.get_section_by_name(".rela.dyn").iter_relocations()}
    def relocation(a):
        r=rela[a]
        if r["r_info_type"]==8: return {"type":8,"target":hex(r["r_addend"])}
        sym=elf.get_section_by_name(".dynsym").get_symbol(r["r_info_sym"])
        return {"type":r["r_info_type"],"symbol":sym.name}
    cs=Cs(CS_ARCH_X86,CS_MODE_64); cs.detail=True
    functions=[]; all_ins={}; calls=[]; raw=[]; branches=[]
    for start,end in BOUNDS.items():
        require(fdes.get(start)==end,"FDE bounds")
        b=read(start,end-start); ins=list(cs.disasm(b,start))
        require(sum(i.size for i in ins)==len(b),"complete decode")
        ips={i.address for i in ins}
        functions.append({"start":hex(start),"end":hex(end),"bytes":len(b),"sha256":digest(b),"instructions":len(ins)})
        for i in ins:
            all_ins[i.address]=i
            if i.group(capstone.CS_GRP_JUMP) and i.operands[0].type==X86_OP_IMM:
                target=i.operands[0].imm
                require(not start<=target<end or target in ips,"branch into instruction")
                branches.append([hex(i.address),i.mnemonic,hex(target)])
            if i.mnemonic=="call":
                row={"owner":hex(start),"site":hex(i.address),"operand":i.op_str}
                op=i.operands[0]
                if op.type==X86_OP_IMM: row["target"]=hex(op.imm)
                elif op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
                    slot=i.address+i.size+op.mem.disp; row["slot"]=hex(slot)
                    if slot in rela: row["relocation"]=relocation(slot)
                calls.append(row)
            if any(a<=i.address<z for a,z in RAW_RANGES):
                raw.append(f"{i.address:#x}\t{i.bytes.hex()}\t{i.mnemonic}\t{i.op_str}".rstrip())
    for va,expected in FACTS.items():
        i=all_ins[va]; require((i.mnemonic,i.op_str)==expected,f"fact {va:#x}")
    # RIP LEA proves the callback address, rather than a raw E8 byte search.
    for site,target in [(0x3b88b86,0x371fb10),(0x3b91a02,0x6474550)]:
        i=all_ins[site]; op=i.operands[1]
        require(i.mnemonic=="lea" and op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP and i.address+i.size+op.mem.disp==target,"callback/data xref")
    locations=[]
    for va in LOCS:
        b=read(va,24); r=relocation(va); require(r["type"]==8,"Location relocation")
        n=int.from_bytes(b[8:16],"little")
        locations.append({"va":hex(va),"path":read(int(r["target"],16),n).decode(),"line":int.from_bytes(b[16:20],"little"),"column":int.from_bytes(b[20:],"little")})
    records={"target_sha256":SHA,"functions":functions,"calls":calls,"branches":branches,"locations":locations,
             "special_relocations":{hex(a):relocation(a) for a in [0x64e4e70,0x64df508,0x6474550,0x64df4a0]},
             "semantic_instruction_facts":len(FACTS),"normalization_masks":[],"target_execution":False}
    return records,"va\tbytes\tmnemonic\toperands\n"+"\n".join(raw)+"\n"

def compare_record(actual, expected):
    require(actual == expected, "evidence mismatch")

def controls(record):
    import copy
    expected=record
    variants=[]
    for name,change in [
        ("FDE end +1",lambda r:r["functions"][0].update(end="0x3b91a29")),
        ("entry +1",lambda r:r["functions"][0].update(start="0x3b91981")),
        ("body corruption",lambda r:r["functions"][0].update(sha256="0"*64)),
        ("wrong target digest",lambda r:r.update(target_sha256="0"*64)),
        ("wrong TLS helper relocation",lambda r:r["special_relocations"]["0x64e4e70"].update(target="0x5bbc211")),
        ("drop final call",lambda r:r["calls"].pop()),
        ("missing branch",lambda r:r["branches"].pop()),
        ("wrong source ownership",lambda r:r["locations"][0].update(path="fees.rs"))]:
        r=copy.deepcopy(record); change(r)
        try:
            compare_record(r, expected)
        except ValueError:
            variants.append(name)
        else:
            raise ValueError("undetected control: "+name)
    return variants

def main():
    ap=argparse.ArgumentParser(); ap.add_argument("--write",action="store_true"); args=ap.parse_args()
    record,raw=collect(ROOT/"artifacts/node/115/hl-node")
    if args.write:
        (HERE/"observations.json").write_text(json.dumps(record,indent=2)+"\n", encoding="utf-8")
        (HERE/"selected.tsv").write_text(raw, encoding="utf-8")
    else:
        compare_record(record,json.loads((HERE/"observations.json").read_text(encoding="utf-8")))
        require(raw==(HERE/"selected.tsv").read_text(encoding="utf-8"),"raw excerpt mismatch")
    rejected=controls(record)
    print(json.dumps({"status":"PASS","capstone":capstone.__version__,"fdes":len(record["functions"]),"decoded_bytes":sum(x["bytes"] for x in record["functions"]),"calls":len(record["calls"]),"branches":len(record["branches"]),"facts":len(FACTS),"rejected_record_controls":rejected,"scope":"static evidence consistency, no native execution or behavioral equivalence"},indent=2))
if __name__=="__main__": main()
