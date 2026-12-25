# SPDX-License-Identifier: MIT
"""Read-only #115 token_to_genesis MessagePack dispatch proof."""
import hashlib
import io
import json
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP, CS_GRP_RET, CS_OP_IMM
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import CallFrameInfo, FDE
from elftools.dwarf.structs import DWARFStructs

if not __debug__:
    raise RuntimeError("assertions required")
sha = lambda b: hashlib.sha256(b).hexdigest()
blob = Path("artifacts/node/115/hl-node").read_bytes()
assert sha(blob) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", sha(blob))
elf = ELFFile(io.BytesIO(blob))
assert elf["e_machine"] == "EM_X86_64"
eh = elf.get_section_by_name(".eh_frame")
frames = CallFrameInfo(io.BytesIO(eh.data()), eh.data_size, eh["sh_addr"],
                       DWARFStructs(True, 32, 8), for_eh_frame=True)
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
outer, wrap, seq, peer, child, key = 0x22e6790, 0x2d56030, 0x2216e70, 0x2758bb0, 0x2759150, 0x2296160
owners = {outer:"abci", wrap:"abci", seq:"foundation", peer:"assets", child:"assets", key:"foundation"}
owners.update({a:"foundation" for a in (0x2293c30,0x25e9c70,0x25e9f10,0x25e8750,0x2385d50)})
rows = {r["start"]: r for r in json.loads(Path("research/catalogue/byte-coverage.json").read_bytes())["windows"]
        if r["start"] in owners}
code, ins = {}, {}
for line in Path("work/index/node-115-fde.tsv").read_text().splitlines()[1:]:
    a, end, _, section, fva, *_ = line.split()
    a = int(a, 16)
    if a not in owners:
        continue
    f = frames._parse_entry_at(int(fva, 16) - eh["sh_addr"])
    assert isinstance(f, FDE) and f["initial_location"] == a and section == ".text"
    z = a + f["address_range"]
    r = rows[a]
    assert z == int(end, 16) == r["end"] and r["component"] == owners[a]
    off, = elf.address_offsets(a, z-a)
    code[a] = blob[off:off+z-a]
    assert sha(code[a]) == r["target_body_sha256"]
    ops = list(md.disasm(code[a], a))
    assert sum(i.size for i in ops) == z-a
    ins.update((i.address, i) for i in ops)
    print(f"FDE {fva} {a:#x}..{z:#x} {owners[a]} raw={r['raw_equal_bytes']}/{z-a}")
assert code.keys() == owners.keys()

def reach(start, forced=None, stop=()):
    todo, seen = [start], set()
    while todo:
        pc = todo.pop()
        if pc in seen:
            continue
        assert start <= pc < start + len(code[start]), (hex(start),hex(pc))
        seen.add(pc)
        i = ins[pc]
        if pc == 0x22176b3:  # _Unwind_Resume@plt
            assert i.mnemonic == "call"
            continue
        if pc in stop or i.group(CS_GRP_RET) or i.mnemonic == "ud2":
            continue
        if i.group(CS_GRP_JUMP):
            assert i.operands[0].type == CS_OP_IMM
            take = (forced or {}).get(pc)
            if take is not False:
                todo.append(i.operands[0].imm)
            if take or i.mnemonic == "jmp":
                continue
        todo.append(pc+i.size)
    return seen

def check(at, *expected):
    for line in expected:
        i = ins[at]
        assert i.mnemonic+" "+i.op_str == line, (hex(at), i.mnemonic, i.op_str, line)
        at += i.size

def string(at):
    i = ins[at]
    assert i.mnemonic == "lea" and i.op_str.startswith("rsi, [rip")
    ptr = at+i.size+i.disp
    n = ins[at+i.size].operands[1].imm
    check(at+i.size, f"mov edx, {n:#x}", "mov rdi, r15", "call 0x25e8750")
    off, = elf.address_offsets(ptr, n)
    return blob[off:off+n]

def edges():
    for base, site, dest in [(outer,0x22e6a13,wrap),(wrap,0x2d5610b,seq),
                             (seq,0x22171f2,peer),(seq,0x221737b,child)]:
        assert site in reach(base)
        check(site, f"call {dest:#x}")

edges()
check(0x22e67a0, "mov r14, rsi")
assert string(0x22e69e8) == b"token_to_genesis"
check(0x22e69e1, "cmp byte ptr [r15 + 0xb], 1", "jne 0x22e6a06")
check(0x22e69fc, "cmp rax, 2", "jne 0x22e6b75", "lea rsi, [r14 + 0x4f0]",
      "mov rdi, rsp", "mov rdx, r15", "call 0x2d56030")
check(0x2d560a5, "lea rsi, [rdi + rdi*2]", "shl rsi, 5", "add rsi, rcx")
check(0x2d560c6, "mov r9d, 2", "mov qword ptr [rsp + 8], r9")
check(0x2d560f8, "mov qword ptr [rsp + 0x48], r8", "lea rax, [rsp + 8]",
      "mov rdi, rbx", "mov rsi, rdx", "mov rdx, rax", "call 0x2216e70")
print("token_to_genesis +0x4f0 -> 0x2d56030 -> 0x2216e70")

def dispatch():
    check(0x2216e81, "mov rax, rdx")
    check(0x2217133, "call 0x2293c30")
    check(0x2293c62, "mov qword ptr [rsp + 0x20], rdx")
    check(0x2293cf5, "mov rdx, qword ptr [rsp + 0x20]")
    check(0x2293d05, "call 0x25e9c70")
    check(0x2296192, "mov qword ptr [rsp + 0x20], rdx")
    check(0x2296225, "mov rdx, qword ptr [rsp + 0x20]")
    assert all("write_uint" in rows[a]["label"] for a in (0x25e9c70,0x25e9f10))
    assert "write_str" in rows[0x25e8750]["label"]
    assert "btree" in rows[0x2385d50]["label"]
    check(0x2216e8a, "cmp qword ptr [rdx], 2", "jne 0x2216ebf",
          "mov rcx, qword ptr [rax + 0x10]", "mov rdx, qword ptr [rax + 0x20]",
          "sub rcx, qword ptr [rax + 8]", "shr rcx, 5")
    inv = ins[0x2216ea0].operands[1].imm
    assert inv*3 % (1<<64) == 1
    check(0x2216eaa, "sub rdx, qword ptr [rax + 0x18]", "imul rcx, rsi",
          "shr rdx, 5", "imul rdx, rsi", "add rdx, rcx", "jmp 0x2216ec3",
          "mov rdx, qword ptr [rax + 0x40]", "movabs rbp, 0x8000000000000000",
          "mov rcx, rdx", "shr rcx, 0x20")
    assert all(i.mnemonic in ("mov","movups") for pc,i in ins.items() if 0x2216ed4 <= pc < 0x2216f0f)
    check(0x2216f0f, "jne 0x2216f34")
    check(0x2216f2f, "mov r15, rbp", "jmp 0x2216f6c", "mov r15d, 0x80")
    check(0x2216f74, "mov qword ptr [rsp + 0x90], r15")
    check(0x221704f, "lea rax, [rbx + 0x60]", "mov qword ptr [rsp + 0x118], rax",
          "lea r12, [rbx + 8]")
    check(0x2217083, "call 0x2385d50", "mov rbx, rax", "mov r12, rdx")
    check(0x2217097, "mov rsi, qword ptr [rsp + 0x90]", "cmp rsi, rbp", "jne 0x22170c0")
    check(0x2217128, "mov rdx, qword ptr [rbx]")
    check(0x2217291, "mov rdx, rbx", "call 0x2296160")
    check(0x229622f, "mov rdx, qword ptr [rdx]")
    check(0x2296238, "call 0x25e9f10")
    for pc in (0x22171e9,0x2217372):
        check(pc, "mov rdi, rsp", "mov rsi, r12", "mov rdx, r13")
    for n in (1, 2**32-1, 2**32, 2**32+1):
        count = sum(((k*96 >> 5)*inv) % (1<<64) for k in (n//2,n-n//2))
        assert count == n
        wide = bool(count >> ins[0x2216ed0].operands[1].imm)
        sentinel = ins[0x2216ec3].operands[1].imm
        capacity = ins[0x2216f34].operands[1].imm if wide else sentinel
        for ring in (True,False):
            path = reach(seq, {0x2216e8e:not ring, 0x2216f0f:wide, 0x2216fd0:ring,
                               0x221700c:not ring, 0x22170a2:capacity != sentinel}, (0x22171f2,0x221737b))
            assert path & {0x22171f2,0x221737b} == ({0x221737b} if n >= 2**32 else {0x22171f2})
            assert path & {0x2217133,0x2217294} == ({0x2217294} if wide else {0x2217133})
dispatch()
print("first row CFG ring/tree n=1,4294967295 -> 0x2758bb0; n=4294967296,4294967297 -> 0x2759150")

# Cross-check the peer's literal slices against overlapping inline stores
# and the independent child declaration, without using the caller symbols.
src = Path("src/node115-assets-token-genesis-ser-mod/l/src/tokgen.rs").read_bytes()
fields = src.split(b"pub struct TokenGenesis {")[1].split(b"}")[0]
names = [line.strip().split(b":")[0][4:] for line in fields.splitlines() if line.strip()]
assert names == [string(a) for a in (0x2758c2c,0x2758d21,0x2758e1d)]
for a,b,c,d in [(0x2758bc0,0x2758c4a,0x2758d3b,0x2758e37),
                (0x2759161,0x27591ed,0x2759315,0x27593e0)]:
    check(a, "mov r14, rsi")
    check(b, "mov rax, qword ptr [r14]")
    check(c, "mov rax, qword ptr [r14 + 0x20]")
    check(d, "add r14, 0x40")

def word(pc):
    i = ins[pc]
    assert i.mnemonic == "movabs" and i.op_str.startswith("rcx, ")
    return i.operands[1].imm.to_bytes(8,"little")

check(0x27591c8, "mov qword ptr [rax + rsi + 5], rcx")
check(0x27591d7, "mov qword ptr [rax + rsi], rcx", "add rsi, 0xd")
i = ins[0x27592f3]
assert i.mnemonic == "movups" and "rip" in i.op_str
pos, = elf.address_offsets(i.address+i.size+i.disp,16)
check(0x27592fa, "movups xmmword ptr [rax + rsi], xmm0")
check(0x2759308, "mov qword ptr [rax + rsi + 0xf], rcx", "add rsi, 0x17")
check(0x2759421, "mov qword ptr [rax + rsi + 7], rcx")
check(0x2759430, "mov qword ptr [rax + rsi], rcx", "add rsi, 0xf")
assert names == [word(0x27591cd)+word(0x27591be)[3:],
                 blob[pos:pos+15]+word(0x27592fe),
                 word(0x2759426)+word(0x2759417)[1:]]
print("peer and owned +0/+32/+64", *(n.decode() for n in names))

def compare(base, directory):
    root = Path("research/work-items") / directory
    j = json.loads((root/"records.json").read_bytes())
    rec, = (r for r in j["records"] if r["start"] == base)
    if base == seq:
        model = j["models"][rec["model"]]
        offset = model["offset"]
        offsets = [f[0] for f in model["fields"]]
    else:
        offset = rec["source_offset"]
        offsets = [f["offset"] for f in rec["relocations"]]
    raw = (root/"bodies.bin").read_bytes()[offset:offset+len(code[base])]
    diff = {n for n,(x,y) in enumerate(zip(raw,code[base],strict=True)) if x!=y}
    assert diff <= {o+k for o in offsets for k in range(4)}
    print(f"{base:#x} unplaced raw differences={len(diff)} fields={len(offsets)} outside=0")
    if base == seq:
        for f in rec["relocations"]:
            o = f["offset"]
            assert f["type"] == 4 and f["addend"] == -4 and o in offsets
            site = base+o-1
            call = ins[site]
            assert call.mnemonic == "call" and call.size == 5
            print(f"  PLT32 -4 {site:#x} {raw[o:o+4].hex()} -> {code[base][o:o+4].hex()} {call.op_str}")
        assert [f["offset"] for f in rec["relocations"]] == [532,708,899,1061,1292]

compare(seq,"RE-002-i3929-l1map-rmp-sequences")
compare(child,"RE-004-i3916-assets-token-genesis-ser-mod")

# Corrupt disposable instruction inputs after digest and FDE validation.
for pc, idx, test in [(0x2216ed0,-1,dispatch),(0x221737b,1,edges)]:
    original = ins[pc]
    damaged = bytearray(original.bytes)
    damaged[idx] ^= 1
    ins[pc], = md.disasm(bytes(damaged), pc)
    try:
        test()
    except AssertionError:
        print(f"rejected {pc:#x} {original.bytes.hex()} -> {damaged.hex()}")
    else:
        raise AssertionError("corruption accepted")
    finally:
        ins[pc] = original
