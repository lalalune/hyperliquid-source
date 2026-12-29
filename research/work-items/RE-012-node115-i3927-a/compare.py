"""Static branch projection, without executing target instructions."""
import hashlib
import struct
import subprocess
import sys
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

binary = Path("artifacts/node/115/hl-node")
digest = hashlib.sha256(binary.read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", digest)
fde = {}
for row in Path("work/index/node-115-fde.tsv").read_text(encoding="utf-8").splitlines()[1:]:
    a, b, *_ = row.split()
    fde[int(a, 16)] = int(b, 16)
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
with binary.open("rb") as f:
    elf = ELFFile(f)

    def read(va, n):
        f.seek(next(elf.address_offsets(va, n)))
        return f.read(n)

    def decode(start):
        stop = fde[start]
        body = read(start, stop-start)
        ins = {i.address: i for i in md.disasm(body, start)}
        assert sum(i.size for i in ins.values()) == len(body)
        print(hex(start), hex(stop), len(ins), hashlib.sha256(body).hexdigest())
        return ins

    code = decode(0x2b41b70)
    parent = decode(0x2af0660)
    assert parent[0x2af0a5f].op_str == "0x2b41b70"
    table = 0x60499c
    entry = table + struct.unpack("<i", read(table, 4))[0]
    assert entry == 0x2b41baa
    rel = {slot: add for slot, kind, add in struct.iter_unpack(
        "<QQq", elf.get_section_by_name(".rela.dyn").data()) if kind == 8}
    for pc, target in [(0x2b41d3c, 0x595b1a0), (0x2b41f2d, 0x3c12800),
                       (0x2b41f75, 0x38d8240)]:
        i = code[pc]
        slot = pc+i.size+i.disp
        assert i.mnemonic == "call" and rel[slot] == target
        print(hex(pc), hex(slot), hex(target), hex(fde[target]))
    fmt = read(0x436a4e, 50)
    assert fmt[25:27] == bytes([192, 21]) and fmt[-2:] == bytes([192, 0])
    prefix, middle = fmt[1:25].decode(), fmt[27:48].decode()

for pc, operand in [(0x2b41bae,"r12d, byte ptr [rbx + 1]"),
                    (0x2b41bb3,"rsi, qword ptr [rbx + 8]"),
                    (0x2b41d2e,"qword ptr [rbx + 0x38], rsi"),
                    (0x2b41eb8,"qword ptr [r15], rdx"),
                    (0x2b41edc,"qword ptr [rsp + 0x448], r13"),
                    (0x2b41f3a,"r12b, r12b"),
                    (0x2b429ec,"qword ptr [r14], rbp"),
                    (0x2b42a0c,"byte ptr [rbx + 0x21], al")]:
    assert code[pc].op_str == operand, code[pc].op_str

# Follow actual fallthroughs and branch destinations. Assume normal helper
# returns, initialized owners with additional strong references, warm global.
def project(selector, mode, height, end, graph):
    pc = entry
    events = []
    for _ in range(150):
        i = graph[pc]
        nxt = pc+i.size
        if pc == 0x2b41c63:
            assert i.op_str == "0x2adce40"
            return events+["child"]
        if pc == 0x2b42d07:
            return events+[f"{prefix}{height}{middle}{end}"]
        if pc == 0x2b41d3c:
            events.append("probe")
        if pc == 0x2b41f2d:
            events.append(f"load={height}")
        if pc == 0x2b41f75:
            return events+["continue"]
        if i.mnemonic == "lock dec":
            offset = graph[pc-4].disp
            events.append({0x30:"release18", 0x28:"release10"}[offset])
        if i.mnemonic == "ret":
            return events+["complete"]
        if i.mnemonic == "jmp":
            nxt = i.operands[0].imm
        elif i.mnemonic.startswith("j"):
            # Each compared value is lifted from its defining input.
            if pc == 0x2b41ebb:
                assert end is not None
                take = {"jb":height < end, "jbe":height <= end}[i.mnemonic]
            else:
                zero = {
                    0x2b41bd0: selector & graph[0x2b41bcd].operands[1].imm == 0,
                    0x2b41d36: mode == graph[0x2b41d32].operands[1].imm,
                    0x2b41d46: int(end is None) == graph[0x2b41d42].operands[1].imm,
                    0x2b41ec9: True, 0x2b41f3d: mode == 0,
                    0x2b41f52: False, 0x2b429be: False,
                    0x2b429d2: False, 0x2b429dc: False,
                }[pc]
                take = {"je":zero, "jne":not zero}[i.mnemonic]
            if take:
                nxt = i.operands[0].imm
        pc = nxt
    raise AssertionError("no boundary reached")


top = 2**64-1
cases = [(a,b,h,e) for a in (0,1,2,255) for b in range(256)
         for h,e in [(0,None),(0,0),(0,1),(2**63-1,2**63),(top,top),(top,1)]]
data = "".join(f"{a} {b} {h} {e if e is not None else '-'}\n" for a,b,h,e in cases)
actual = subprocess.run([sys.argv[1]], input=data, text=True, capture_output=True,
                        check=True).stdout.splitlines()
for case, result in zip(cases, actual, strict=True):
    expected = ",".join(project(*case, code))
    assert expected == result, (case, expected, result)
    if case[0] == 0 and case[1] in (0,1,2) and case[2] == 0:
        print(case, result)
print(len(actual), "traces agree")
for pc, index, mask in [(0x2b41bcd,-1,3),(0x2b41d32,-1,3),
                        (0x2b41ebb,1,4),(0x2b41f3d,0,1),(0x2b429b6,-1,0x18)]:
    changed = bytearray(code[pc].bytes)
    changed[index] ^= mask
    replacement = next(md.disasm(bytes(changed), pc))
    graph = code | {pc:replacement}
    differences = sum(",".join(project(*case,graph)) != result
                      for case,result in zip(cases,actual,strict=True))
    assert differences
    print(hex(pc), replacement.mnemonic, replacement.op_str, differences, "mismatches")
