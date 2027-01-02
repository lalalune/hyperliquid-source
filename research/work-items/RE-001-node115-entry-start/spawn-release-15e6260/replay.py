"""Follow one current-thread task through bind, handoff and cleanup."""
import contextlib
import hashlib
import io
from pathlib import Path
import re
import runpy
import struct

if not __debug__:
    raise SystemExit("assertions required")
root = Path(__file__).parent
prev = root.parent / "deque-task-5ce1980"
log = io.StringIO()
with contextlib.redirect_stdout(log):
    parent = runpy.run_path(str(prev / "replay.py"))
if not (log.getvalue() == (prev / "offline.txt").read_text()):
    raise AssertionError()
ctx = parent["ctx"]
body, slot, edge, window = (parent[k] for k in ("body","slot","edge","window"))
print(ctx["digest"], "deque replay", hashlib.sha256(log.getvalue().encode()).hexdigest())
ins = {}

def record(start, end, prefix):
    data = body(start, end, "node115-"+prefix+"-"+format(start,"x"))
    for i in ctx["md"].disasm(data,start):
        ins[i.address] = i
    return data

def sequence(site, expected):
    for text in expected.split("|"):
        i = ins[site]
        if not (i.mnemonic+" "+i.op_str == text):
            raise AssertionError((hex(site),i.mnemonic,i.op_str,text))
        site += i.size

def landing(start, fde):
    offset = fde-ctx["elf"].get_section_by_name(".eh_frame")["sh_addr"]
    if not (re.search(rf"^{offset:08x} .* FDE .* pc={start:016x}\.\.",ctx["frames"],re.M)):
        raise AssertionError()
    ctx["fde"][start] = fde
    table, rows = ctx["lsda"](start)
    print(table.hex())
    for row in rows:
        print(*map(hex,row))
    return rows

def route(rows, site, pad):
    if not ([(p,a) for lo,hi,p,a in rows if lo<=site<hi] == [(pad,0)]):
        raise AssertionError()

record(0x15e6260,0x15e637a,"i3929-p01tc")
record(0x15fc4a0,0x15fc5b1,"i3929-tr")
record(0x16005e0,0x1600825,"w20-vendored-deps")
target = record(0x150d9f0,0x150da30,"conc-w17")
record(0x15e4ea0,0x15e4f71,"conc-w17")
record(0x5cf3940,0x5cf3a0b,"rust-vendor-w6-vendored-crates")
for site,dest in [(0x15e629a,0x15fc4a0),(0x15e62ab,0x16005e0),(0x15e62fe,0x5cf3940),
                  (0x15e6326,0x150d9f0),(0x5cf39f8,0x5ce0ab0),(0x15fc52e,0x64df590),
                  (0x15e4f01,0x64df4a0),(0x15e4f5d,0x64df4a0)]:
    edge(site,dest)
sequence(0x15e629f,"mov rbx, rax|mov rdi, r15|mov rsi, rax|mov rdx, rax")
sequence(0x15fc4d3,"mov qword ptr [rsp], rcx")
lea = ins[0x15fc4e0]
if not (lea.mnemonic == "lea" and lea.op_str.startswith("rax, [rip +")):
    raise AssertionError()
ops = lea.address+lea.size+lea.operands[1].mem.disp
if not (ops == 0x64025a0):
    raise AssertionError()
sequence(0x15fc4e7,"mov qword ptr [rsp + 0x10], rax")
sequence(0x15fc561,"movaps xmm1, xmmword ptr [rsp + 0x10]")
sequence(0x15fc578,"movaps xmmword ptr [rax + 0x10], xmm1|movaps xmmword ptr [rax], xmm0")
layout = window(ops+56,24)
if not (struct.unpack("<QQQ",layout) == (80,32,40)):
    raise AssertionError()
print("links scheduler id",layout.hex())
slot(ops+16,0x15e4ea0)
slot(ops+48,0x15e6130)
slot(0x64df590,0x63577f0)
slot(0x64df4a0,0x635de30)
sequence(0x16005ee,"mov r14, rdx|mov r15, rsi")
sequence(0x1600652,"mov rax, qword ptr [r15 + 0x10]|xor ebp, ebp|mov rdi, r15|call qword ptr [rax + 0x30]")
sequence(0x1600672,"je 0x1600743")
sequence(0x1600743,"mov rax, qword ptr [r14 + 0x10]|mov rdi, r14|call qword ptr [rax + 0x10]|xor r14d, r14d|mov rax, r14")
sequence(0x15e62b0,"mov r15, rax|mov qword ptr [rsp], rax")
sequence(0x15e62ec,"test r15, r15|je 0x15e6303")
sequence(0x15e62f8,"mov rdi, r14|mov rsi, r15")
rows = landing(0x15e6260,0x105e8dc)
route(rows,0x15e62ab,0x15e634e)
route(rows,0x15e62e9,0x15e631b)
route(rows,0x15e62fe,0x15e6316)
sequence(0x15e631e,"test r15, r15|je 0x15e632b|mov rdi, rsp")
route(landing(0x5cf3940,0x13d475c),0x5cf398f,0x5cf39f2)
sequence(0x5cf3957,"mov qword ptr [rsp + 8], rsi")
sequence(0x5cf3980,"lea r15, [rsp + 8]")
sequence(0x5cf39f5,"mov rdi, r15")
one = parent["one"]
raw = one.data()
def place(destinations):
    data = bytearray(raw)
    rel = parent["elf"].get_section_by_name(".rela"+one.name)
    for r,dest in zip(rel.iter_relocations(),destinations,strict=True):
        off = r["r_offset"]
        data[off:off+4] = struct.pack("<i",dest+r["r_addend"]-0x150d9f0-off)
    return bytes(data)
refs = [0x94cff5,0x64c5f20,0x64df730]
if not (place(refs) == target):
    raise AssertionError()
print("two builds",hashlib.sha256(parent["obj"]).hexdigest(),raw.hex())
print("raw",sum(x==y for x,y in zip(raw,target,strict=True)),"placed 64/64 masks 0",target.hex())
for i in range(3):
    shifted = refs.copy()
    shifted[i] += 1
    if not (place(shifted) != target):
        raise AssertionError()
for check,args in [(slot,(ops+32,0x15e4ea0)),(route,(rows,0x15e62fe,0x15e631b)),
                   (sequence,(0x160074a,"call qword ptr [rax + 0x20]"))]:
    try:
        check(*args)
    except AssertionError:
        continue
    raise AssertionError(args)
print("rejected 3 shifted references, wrong table slot, wrong landing and wrong callback offset")
