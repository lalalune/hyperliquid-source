"""Check selected #115 write edges. Never execute the ELF."""
import hashlib
import json
import mmap
import struct
from pathlib import Path
import capstone as cs

if not __debug__:
    raise RuntimeError("optimised Python disables checks")
sha = lambda b: hashlib.sha256(b).hexdigest()
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
with open("artifacts/node/115/hl-node", "rb") as f:
    elf = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
assert sha(elf) == digest
out = Path("work/i11358-pair-b")
raw = [digest, "ELF VA, bytes, Intel syntax. FDE and source hashes below use unmasked bodies."]
dis = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
dis.detail = True
print("Capstone", cs.__version__)
# Only the named registry parts, one at a time. No generated catalogue needed.
groups = {
    "fp-abci": [0x3c27a20],
    "storage-p01-rebuilds": [0x3d4c6a0],
    "fp-storage": [0x3d5eba0],
    "dep-native-libraries-01": [0x5d34a00, 0x5d34ac0, 0x5d34d60, 0x5d34410,
                                0x5d3a910, 0x5d85480, 0x5d2d3e0, 0x5e940a0],
    "dep-native-libraries-02": [0x5d34a40, 0x5d34da0, 0x5e91ed0],
}
hdr = 0xb9ea40
assert elf[hdr:hdr+4] == bytes.fromhex("011b033b")
count = struct.unpack_from("<I", elf, hdr+8)[0]

def fde(va):
    left, right = 0, count
    while left < right:
        mid = (left + right) // 2
        start, ptr = struct.unpack_from("<ii", elf, hdr + 12 + mid*8)
        if hdr + start < va:
            left = mid + 1
        elif hdr + start > va:
            right = mid
        else:
            p = hdr + ptr
            assert 0xca6ed8 <= p < 0x1418254
            size, cie, rel, length = struct.unpack_from("<IIiI", elf, p)
            assert size >= 12 and cie and p+8+rel == va
            return p, va+length
    raise AssertionError(hex(va))

def registry(part, starts):
    with open(f"research/byte-windows/{part}.json") as f:
        return {r["start"]: r for r in json.load(f)["windows"] if r["start"] in starts}

ins = {}
equal = 0
for group, starts in groups.items():
    reg = registry(group, starts)
    for va in starts:
        r = reg[va]
        p, end = fde(va)
        assert end == r["end"] and r["target"] == "node115"
        body = elf[va-0x1000:end-0x1000]
        assert sha(body) == r["target_body_sha256"]
        s = r["source"]
        assert s["encoding"] == "binary"
        with open(s["path"], "rb") as f:
            f.seek(s["offset"])
            built = f.read(s["length"])
        assert sha(built) == s["body_sha256"] and len(built) == len(body)
        equal += built == body
        raw.append(f"{va:#x}..{end:#x} FDE {p:#x} {elf[p:p+16].hex()} {group} {r['id']}\n"
                   f"target {sha(body)} source {sha(built)} equal={built == body}")
        seq = list(dis.disasm(body, va))
        assert sum(i.size for i in seq) == len(body)
        ins.update((i.address, i) for i in seq)
print(f"FDE + registry + source pins {sum(map(len, groups.values()))}, prior raw equal {equal}")
# .rela.dyn, R_X86_64_RELATIVE. Preserve only the selected records.
slots = {0x64e7390, 0x64e96b0, 0x64e96b8, 0x64e6f70, 0x64e6f78, 0x64e6f80,
         0x64e6f88, 0x64ed088, 0x64c83a0, 0x64c9360, 0x64c9190, 0x64c9448}
rel = {}
for p in range(0x6be8, 0x6be8+0x163cc8, 24):
    a, kind, dest = struct.unpack_from("<QQq", elf, p)
    if a in slots:
        assert kind == 8 and a not in rel
        rel[a] = dest
        raw.append(f"RELA {p:#x} {elf[p:p+24].hex()} {a:#x} -> {dest:#x}")
assert set(rel) == slots

def rip(i):
    m = i.operands[-1].mem
    assert m.base == cs.x86.X86_REG_RIP
    return i.address + i.size + m.disp

def check(d, links):
    for site, dest in [(0x3c27b78, 0x3d4c6a0), (0x3d4c757, 0x3d5eba0),
                       (0x5e94113, 0x5e91ed0)]:
        assert d[site].mnemonic == "call" and d[site].operands[0].imm == dest
    for site, dest in [(0x3d4c6af, 0x5d34a00), (0x3d4c71f, 0x5d34ac0),
                       (0x3d4c73d, 0x5d34a40), (0x3d4c778, 0x5d3a910),
                       (0x3d5ebb7, 0x5d34d60), (0x3d5ebe0, 0x5d34410),
                       (0x3d5ec99, 0x5d3a910), (0x3d5eca2, 0x5d34da0)]:
        assert d[site].mnemonic == "call" and links[rip(d[site])] == dest
    # SysV argument flow on the non-StackableDB option path.
    for address, asm in {
        0x3d4c743:"test eax, eax", 0x3d4c754:"mov rdx, rbx",
        0x3d5ebae:"mov r13, rdx", 0x3d5ebb1:"mov r12, rsi",
        0x3d5ebd7:"mov rdi, r12", 0x3d5ebda:"mov rsi, rax", 0x3d5ebdd:"mov rdx, r13",
        0x5d8549d:"lea rdi, [rdi + 8]", 0x5d854cd:"mov qword ptr [rdi - 8], rax",
        0x5d34415:"mov r9, rsi", 0x5d34420:"mov rsi, qword ptr [rdi]",
        0x5d34433:"mov rax, qword ptr [rsi]", 0x5d344fb:"mov rcx, rdx",
        0x5d344fe:"mov rdx, r9", 0x5d34504:"call rax",
        0x5e940aa:"mov r15, rdx", 0x5e940bc:"mov r12, rcx",
        0x5e940e0:"mov rdx, qword ptr [rdx + 0x10]", 0x5e940fd:"mov rcx, r12",
        0x5e94102:"mov rdx, r15", 0x5e91eef:"mov qword ptr [rbp - 0x6d8], rdx",
        0x5e91f52:"mov eax, dword ptr [rax + 8]", 0x5e91f5d:"cmp eax, 4",
        0x5e92037:"mov rax, qword ptr [rax + 0x10]", 0x5e9203b:"and rax, 0xfffffffffffffff7",
        0x5e92095:"cmp byte ptr [rax], 0", 0x5e9209a:"cmp byte ptr [rax + 1], 0",
    }.items():
        i = d[address]
        assert i.mnemonic + " " + i.op_str == asm, hex(address)
    assert rip(d[0x5d854c2]) == 0x64c9358
    base = rip(d[0x5d854c2]) + d[0x5d854c9].operands[1].imm
    assert links[links[base-8]+8] == 0x96ce90
    slot = d[0x5d34436].operands[1].mem.disp
    assert slot == 0xe0 and links[base+slot] == 0x5e940a0
    assert links[rip(d[0x5d3443d])] == links[0x64c83a0] == 0x5d2d3e0
    for site, op, target in [(0x3d4c745, "je", 0x3d4c775), (0x3d5ebee,"je",0x3d5ec3e),
                             (0x5d34444,"jne",0x5d344f8), (0x5e940ef,"jne",0x5e94190),
                             (0x5e91f5b,"ja",0x5e91fb8), (0x5e91f60,"je",0x5e92030),
                             (0x5e92046,"jne",0x5e92180), (0x5e92098,"je",0x5e920a4),
                             (0x5e9209e,"jne",0x5e92480)]:
        assert d[site].mnemonic == op and d[site].operands[0].imm == target
    # Extract only initialized fields of the allocated object. Padding is unknown.
    assert d[0x5d34d68].operands[1].imm == 24
    assert d[0x5d34d72].op_str == "edx, edx" and d[0x5d34d72].mnemonic == "xor"
    values = []
    for site, off, width in [(0x5d34d74,0,4), (0x5d34d7a,4,2), (0x5d34d7e,8,4), (0x5d34d85,16,8)]:
        dst, src = d[site].operands
        assert d[site].mnemonic == "mov" and dst.mem.base == cs.x86.X86_REG_RAX
        assert dst.mem.disp == off and dst.size == width
        if off == 4:
            assert src.reg == cs.x86.X86_REG_DX
            values.extend([0, 0])
        else:
            assert src.type == cs.x86.X86_OP_IMM
            values.extend(src.imm.to_bytes(width, "little") if off == 0 else [src.imm])
    assert values == [0]*6 + [4, 0]
    return values

values = check(ins, rel)
print("TARGET_FIELDS=" + ",".join(map(str, values)))
for site, offset in [(0x3d4c745,0), (0x5d34436,3), (0x5d34d74,2), (0x5d34d7e,3),
                     (0x5d344fe,2), (0x5e94113,1), (0x5e9209e,1)]:
    data = bytearray(ins[site].bytes)
    data[offset] ^= 1
    mutated = next(dis.disasm(bytes(data),site))
    try:
        check({**ins, site:mutated},rel)
    except AssertionError:
        print(f"rejected {site:#x} +{offset} {mutated.mnemonic} {mutated.op_str}")
    else:
        raise AssertionError("mutation accepted")
for slot in [0x64e6f70,0x64e6f78,0x64c9448]:
    try:
        check(ins,{**rel,slot:rel[slot]+1})
    except AssertionError:
        print(f"rejected RELA {slot:#x} addend +1")
    else:
        raise AssertionError("wrong addend accepted")
for va, end in [(0x3c27b72,0x3c27b7f), (0x3d4c6af,0x3d4c6c9), (0x3d4c70f,0x3d4c77e),
                (0x3d5ebae,0x3d5ebf0), (0x3d5ec3e,0x3d5ec4d), (0x3d5ec87,0x3d5eca8),
                (0x5d34d60,0x5d34d92), (0x5d85499,0x5d854d1), (0x5d34410,0x5d3444a),
                (0x5d344f8,0x5d34508), (0x5d344a4,0x5d344b5), (0x5e940a0,0x5e94118),
                (0x5e91eeb,0x5e91f81), (0x5e92030,0x5e920a4), (0x5e92480,0x5e924b7)]:
    while va < end:
        i = ins[va]
        raw.append(f"{va:#x} {i.bytes.hex():<24} {i.mnemonic} {i.op_str}".rstrip())
        va += i.size
    assert va == end
for va, data in [(0x96ce90,b"N7rocksdb6DBImplE"),(0x969678,b"Sync writes has to enable WAL.")]:
    assert elf[va:va+len(data)+1] == data+b"\0"
    raw.append(f"{va:#x} {data.hex()}00 {data.decode()}")
assert rip(ins[0x5e92499]) == 0x969678
(out/"raw.txt").write_text("\n".join(raw)+"\n", encoding="utf-8")
