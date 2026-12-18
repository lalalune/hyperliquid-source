"""Independent instruction and displacement checks for #115. MIT."""
import hashlib
import json
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

import capstone as cs

here = Path(__file__).resolve().parent
m = runpy.run_path(str(here/"compare.py"))
decode = runpy.run_path("research/work-items/RE-011-evm-block-json-22eb590/operands.py")["decode"]
md = cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
md.detail = True
doc = json.loads((here/"records.json").read_bytes())
check, v = m["check"], m["v"]
image = v.Image(v.TARGET.read_bytes())
check(doc["target_sha256"] == v.TARGET_SHA == hashlib.sha256(image.data).hexdigest(),"input")
rows = doc["records"]
check([r["start"] for r in rows] == [0x16f2520,0x16f41f0,0x16f4700],"starts")
symbols = {".text."+r["symbol"]:r["start"] for r in rows}
ins, operands = decode(md,0x16ef450,image.read(0x16ef450,468))
edge, = [r for r in doc["constructor"]["relocations"] if r["offset"]==450]
check(operands[450] == (4,symbols[edge["object_symbol"]]) == (4,0x16f2520),"caller edge")
total = 0
for row in rows:
    a, n = row["start"], row["end"]-row["start"]
    raw = image.read(a,n)
    check(raw.hex()==row["target_hex"],"target")
    code = bytes.fromhex(row["source_hex"])
    ins, operands = decode(md,a,raw)
    fields = row["relocations"]
    local = set(operands) - {r["offset"] for r in fields}
    check(len(local) == (6 if a == m["DROP"] else 0), "local jumps")
    for i in local:
        kind, address = operands[i]
        check(kind == 4 and ins[a+i-1].mnemonic == "jmp" and address in ins, "internal jump")
    check(len(fields) + len(local) == len(operands), "coverage")
    mask = set()
    for field in fields:
        i, key = field["offset"], field["object_symbol"]
        kind, address = operands[i]
        check(field["kind"] in ((2,9) if kind==2 else (4,)),"kind")
        check([hex(address)] == row["comparison"]["symbol_to_target"][key],"operand")
        if key.startswith(".text."):
            check(symbols[key] == address,"nested edge")
        mask.update(range(i,i+4))
    equal = [x==y for x,y in zip(raw,code,strict=True)]
    check(all(ok or i in mask for i,ok in enumerate(equal)) and len(mask)==4*len(fields),"text")
    for table in row["tables"]:
        check(all(int(x,16) in ins for x in table["labels"]),"labels")
    total += n-len(mask)
check(total==1092,"total")
print(v.TARGET_SHA,"3 cleanup bodies, 42 operands and 4 dispatch labels verified")

# Identify the fifth method at all four direct dispatch sites and the Tx tail.
sites = {}
for row in rows:
    instructions = list(md.disasm(bytes.fromhex(row["target_hex"]),row["start"]))
    for j, i in enumerate(instructions):
        if i.mnemonic=="call" and "[" in i.op_str and "rip" not in i.op_str:
            offset = instructions[j-4].operands[1].mem.disp
            expected = [("mov","rax",0),("mov","rsi",8),("lea","rdi",24),("mov","rdx",16)]
            for op, (mn, reg, add) in zip(instructions[j-4:j],expected,strict=True):
                check((op.mnemonic,op.op_str)==(mn,f"{reg}, {'qword ptr ' if mn=='mov' else ''}[rbx + {offset+add:#x}]"),"buffer")
            check(i.op_str=="qword ptr [rax + 0x20]","method")
            sites[i.address]=offset
        elif i.mnemonic=="jmp" and i.op_str=="rax":
            tail = [op.mnemonic+" "+op.op_str for op in instructions[j-11:j]]
            check(tail==["mov rax, qword ptr [rbx + 0x20]", "mov rsi, qword ptr [rbx + 0x28]",
                         "mov rax, qword ptr [rax + 0x20]", "mov rdx, qword ptr [rbx + 0x30]",
                         "add rbx, 0x38", "mov rdi, rbx", "pop rbx", "pop r12", "pop r13",
                         "pop r14", "pop r15"],"tail")
            sites[i.address]=32
check(sites=={0x16f2568:32,0x16f2603:48,0x16f26b0:48,0x16f2769:48,0x16f42a0:32},"sites")

block = Path("research/work-items/RE-002-node115-bytes-block-link")
ref = json.loads((block/"linked-comparison.json").read_bytes())
code = (block/"linked-code.bin").read_bytes()
check(ref["target_sha256"]==v.TARGET_SHA and hashlib.sha256(code).hexdigest()==ref["code_sha256"],"reference")
methods = {r["start"]:r for r in ref["records"]}
tables = ref["tables"]
pointers = {tables["first"]+i:a for i,a in tables["pointers"]}
with v.TARGET.open("rb") as f:
    dynamic = ELFFile(f).get_section_by_name(".rela.dyn").data()
rel = {a:b for a,k,b in struct.iter_unpack("<QQq",dynamic) if k==8}
canonical = [0x6403fc0,0x6404008,0x64040c0,0x64040e8,0x6404170]
def slots(a):
    return [rel[a+i] for i in range(0,40,8)]

def body(a):
    r = methods[a]
    length = r["length"] if "length" in r else r["end"]-a
    result = code[r["offset"]:r["offset"]+length]
    check(len(result)==length and hashlib.sha256(result).hexdigest()==r["sha256"],"reference method")
    return result

for a in canonical:
    entries = slots(a)
    check(entries==[pointers[a+i] for i in range(0,40,8)],"table")
    for b in entries:
        check(image.read(b,len(body(b)))==body(b),"linked method")
    print(hex(a),*map(hex,entries),methods[entries[-1]]["builds"][0]["symbol"])
original = slots(canonical[0])
check(methods[original[0]]["builds"][0]["fields"]==[[22,2,"anon.1",canonical[0],-4]],"clone field")
static = sorted(a-8 for a,b in rel.items() if b==original[1] and rel.get(a+8)==original[2])
check(len(static)==56 and canonical[0] in static,"static tables")
def matches(a, entries):
    clone = entries[0]
    linked = body(original[0])
    disp = struct.pack("<i",a-clone-26)
    return (image.read(clone,len(linked))==linked[:22]+disp+linked[26:] and
            all(image.read(b,len(body(c)))==body(c) for b,c in zip(entries[1:],original[1:],strict=True)))

for a in static:
    entries = slots(a)
    check(matches(a,entries) and not matches(a+8,entries),"table self reference")
    check(not matches(a,entries[:3]+entries[3:][::-1]),"swapped methods")
    print(hex(a),*map(hex,entries))
print("5 dispatch sites, 5 canonical tables, 55 additional static tables, 112 negative controls")
