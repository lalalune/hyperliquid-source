"""Static #115 listener and signed-action decoder comparison. Run at repo root."""
import hashlib
import json
from pathlib import Path
import subprocess
import tomllib

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("enable assertions")

node = Path("artifacts/node/115/hl-node")
image = node.read_bytes()
sha = hashlib.sha256(image).hexdigest()
assert sha == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", sha, "capstone", cs.__version__)
parent = Path("src/node115-noop-preimage")
dep = tomllib.loads((parent / "Cargo.toml").read_text())["dependencies"]["permutation"]
child = parent / dep["path"]
manifest = tomllib.loads((child / "Cargo.toml").read_text())
assert dep["package"] == manifest["package"]["name"] == "node115-noop-permutation-adapter"
assert (child / manifest["lib"]["path"]).samefile("src/node115-sponge-permutation/lib.rs")
assert "permutation::permute(&mut lanes)" in (parent / "src/lib.rs").read_text()
print(dep["package"], manifest["lib"]["path"])

listener, peer, small = 0x2af8be0, 0x36abb10, 0x36ac200
update, finish, perm = 0x5cda910, 0x5cdad40, 0x5cda380
recover, prior = 0x1536a90, 0x38f6320
wanted = {listener, peer, small, update, finish, perm, recover, prior}
with node.open("rb") as stream:
    elf = ELFFile(stream)
    section = elf.get_section_by_name(".text")
    bias = section["sh_addr"] - section["sh_offset"]
    eh = elf.get_section_by_name(".eh_frame")["sh_addr"]
    rela = elf.get_section_by_name(".rela.dyn")
    symbols = elf.get_section(rela["sh_link"])
    slots = {}
    for r in rela.iter_relocations():
        if r["r_info_type"] == 8 and r["r_addend"] in wanted:
            slots[r["r_offset"]] = r["r_addend"]
        if r["r_info_type"] == 6 and symbols.get_symbol(r["r_info_sym"]).name == "memcpy":
            slots[r["r_offset"]] = "memcpy"

index = {}
with open("work/index/node-115-fde.tsv") as rows:
    next(rows)
    for line in rows:
        a, b, _, _, fde, *_ = line.split()
        if int(a, 16) in wanted | {0x38f6c90, 0x38fcfe0}:
            index[int(a, 16)] = int(b, 16), int(fde, 16)
frames = {}
with subprocess.Popen(["readelf", "-wf", node], stdout=subprocess.PIPE, text=True) as proc:
    for line in proc.stdout:
        if " FDE " in line:
            a, b = (int(x, 16) for x in line.split("pc=")[1].split()[0].split(".."))
            if a in index:
                frames[a] = b, eh + int(line.split()[0], 16)
assert proc.returncode == 0 and frames == index and frames.keys() == wanted | {0x38f6c90, 0x38fcfe0}

md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def decode(a, raw):
    ins = {i.address: i for i in md.disasm(raw, a)}
    end = a + len(raw)
    last = next(reversed(ins.values()))
    assert last.address + last.size == end
    for i in ins.values():
        if i.group(cs.CS_GRP_JUMP):
            if i.operands[0].type == cs.CS_OP_IMM:
                if i.operands[0].imm not in ins:
                    assert a == prior and i.mnemonic == "jmp" and i.operands[0].imm in frames
                    print("external", hex(i.address), i.mnemonic, i.op_str)
            if i.mnemonic != "jmp":
                assert i.address + i.size in ins
    return ins


bodies = {}
code = {}
for a, (end, fde) in sorted(frames.items()):
    if a not in wanted:
        continue
    raw = image[a-bias:end-bias]
    bodies[a] = raw
    code[a] = decode(a, raw)
    print(f"FDE {fde:x} {a:x}..{end:x} bytes={len(raw)} ins={len(code[a])} sha256={hashlib.sha256(raw).hexdigest()}")


def edge(i):
    assert i.mnemonic == "call"
    op = i.operands[0]
    assert op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP
    slot = i.address + i.size + op.mem.disp
    return slot, slots[slot]


def check(ins, start, pattern):
    pc = start
    for expected in pattern.splitlines():
        i = ins[pc]
        actual = (i.mnemonic + " " + i.op_str).strip()
        if expected.startswith("@"):
            target = edge(i)[1]
            actual = "@" + (hex(target) if isinstance(target, int) else target)
        assert actual == expected, (hex(pc), actual, expected)
        pc += i.size
    return pc


check(code[listener], 0x2af90af, """mov rax, qword ptr [rsp + 0x458]
mov rsi, qword ptr [rax + 0x18]
mov rdx, qword ptr [rax + 0x20]
lea rdi, [rsp + 0x1a0]
@0x36ac200
cmp word ptr [rsp + 0x1a0], 0x1a2
jne 0x2af94b4""")
print("listener", hex(edge(code[listener][0x2af90c7])[0]), "->", hex(small))


def stack(n):
    if isinstance(n, bool) or n < 0:
        raise ValueError("stack offset must be non-negative: %r" % (n,))
    return "[rsp]" if not n else f"[rsp + {n:#x}]"


def bind(ins, compact):
    if compact:
        n, length, state = "r12", "r14", "r12"
        sig, ctx, out, tmp, digest = 40, 144, 0, 368, 112
        pc = check(ins, small, """push r15
push r14
push r12
push rbx
sub rsp, 0x258
mov rbx, rdi
cmp rdx, 0x86
ja 0x36ac224
mov word ptr [rbx], 0x8a
jmp 0x36ac40a
lea r14, [rdx - 0x41]
mov word ptr [rsp + 0x170], 0x8b
lea rdi, [rsp + 0x170]
mov r15, rsi
mov r12, rdx
call 0x38f6320""")
    else:
        n, length, state = "r14", "r12", "r13"
        sig, ctx, out, tmp, digest = 48, 608, 176, 208, 576
        pc = check(ins, peer, """push rbp
push r15
push r14
push r13
push r12
push rbx
sub rsp, 0x538
mov rbx, rdi
cmp rdx, 0x87
jae 0x36abb36
mov cx, 0x8a
jmp 0x36abcf1
mov r14, rdx
mov r15, rsi
lea r12, [rdx - 0x41]
mov word ptr [rsp + 0xd0], 0x8b
lea rdi, [rsp + 0xd0]
call 0x38f6320""")
    regs = ["rax", "rcx", "rdx", "rsi"]
    for half in (0, 32):
        for j, reg in enumerate(regs):
            distance = 65 - half - 8*j
            pc = check(ins, pc, f"mov {reg}, qword ptr [r15 + {n} - {hex(distance) if distance >= 10 else distance}]")
        for reg in regs:
            pc = check(ins, pc, f"bswap {reg}")
        for j, reg in enumerate(reversed(regs)):
            pc = check(ins, pc, f"mov qword ptr {stack(sig+half+8*j)}, {reg}")
    pc = check(ins, pc, f"""movzx eax, byte ptr [r15 + {n} - 1]
mov byte ptr {stack(sig+64)}, al
xorps xmm0, xmm0""")
    for offset in [out+16, out, *range(ctx+192, ctx-1, -16)]:
        pc = check(ins, pc, f"movaps xmmword ptr {stack(offset)}, xmm0")
    copy = "r14" if compact else "r12"
    dest = "mov rsi, rsp" if compact else f"lea rsi, {stack(out)}"
    pc = check(ins, pc, f"""mov qword ptr {stack(ctx+208)}, 0x88
mov word ptr {stack(ctx+216)}, 1
lea {state}, {stack(ctx)}
mov rdi, {state}
mov rsi, r15
mov rdx, {length}
@0x5cda910
lea {copy}, {stack(tmp)}
mov edx, 0xe0
mov rdi, {copy}
mov rsi, {state}
@memcpy
{dest}
mov edx, 0x20
mov rdi, {copy}
@0x5cdad40
movaps xmm0, xmmword ptr {stack(out)}
movaps xmm1, xmmword ptr {stack(out+16)}
movaps xmmword ptr {stack(digest)}, xmm0
movaps xmmword ptr {stack(digest+16)}, xmm1
lea rdi, {stack(tmp)}
lea rsi, {stack(sig)}
lea rdx, {stack(digest)}
@0x1536a90
cmp byte ptr {stack(tmp)}, 1""")
    if compact:
        assert check(ins, pc, """jne 0x36ac3cd
mov rax, qword ptr [rsp + 0x178]
mov word ptr [rbx], 0x7e
mov qword ptr [rbx + 8], rax
jmp 0x36ac40a
movzx eax, word ptr [rsp + 0x175]
mov word ptr [rbx + 6], ax
mov eax, dword ptr [rsp + 0x171]
mov dword ptr [rbx + 2], eax
mov rax, qword ptr [rsp + 0x177]
movzx ecx, word ptr [rsp + 0x183]
mov word ptr [rbx + 0x14], cx
mov ecx, dword ptr [rsp + 0x17f]
mov dword ptr [rbx + 0x10], ecx
mov qword ptr [rbx + 8], rax
mov word ptr [rbx], 0x1a2
mov rax, rbx
add rsp, 0x258
pop rbx
pop r12
pop r14
pop r15
ret""") == frames[small][0]
    else:
        check(ins, pc, "jne 0x36abd0d")


bind(code[small], True)
bind(code[peer], False)

# Compare disjoint callers with different frames, without masking any bytes.
for left, right in [(0x36ac352, 0x36abc6b), (0x36ac36b, 0x36abc84),
                    (0x36ac37c, 0x36abc9a), (0x36ac3aa, 0x36abcd5)]:
    x, y = code[small][left], code[peer][right]
    assert edge(x) == edge(y)
    assert x.size == y.size == 6
    delta = [j for j in range(6) if x.bytes[j] != y.bytes[j]]
    print(f"{left:x}/{right:x} {x.bytes.hex()}/{y.bytes.hex()} diff={delta} slot={edge(x)[0]:x}")

check(code[update], 0x5cda91b, """mov r12, rdx
mov r14, rsi
mov rbx, rdi
cmp byte ptr [rdi + 0xd9], 0
je 0x5cda95a""")
check(code[update], 0x5cda95a, """mov rdi, qword ptr [rbx + 0xc8]
mov r13, qword ptr [rbx + 0xd0]
sub r13, rdi
jb 0x5cdad2d
cmp r12, r13
jae 0x5cda9c5""")
check(code[update], 0x5cda9d0, """mov rdi, rbx
@0x5cda380
add rbp, r13
sub r15, r13""")
check(code[finish], 0x5cdad51, """mov r14, rdx
mov qword ptr [rsp], rsi
mov rsi, rdi
lea rdi, [rsp + 8]
mov edx, 0xe0
@memcpy
cmp byte ptr [rsp + 0xe1], 1
jne 0x5cdadb5""")
check(code[finish], 0x5cdadd7, """mov rdi, qword ptr [rsp + 0xd8]
movzx ecx, byte ptr [rsp + 0xe0]
xor byte ptr [rsp + rax + 8], cl
test rdi, rdi
je 0x5cdb030
dec rdi
cmp rdi, 0xc8
ja 0x5cdafd8
je 0x5cdaf9b
xor byte ptr [rsp + rdi + 8], 0x80
lea rdi, [rsp + 8]
@0x5cda380
mov qword ptr [rsp + 0xd0], 0
mov rax, qword ptr [rsp + 0xd8]
xor edi, edi
mov r15, rax
cmp r14, rax
jae 0x5cdae53""")
assert edge(code[update][0x5cda9d3]) == edge(code[finish][0x5cdae14])
print("update/full and finalize/pad ->", hex(edge(code[finish][0x5cdae14])[0]), hex(perm))

# Report the local catalogue snapshot separately from static facts.
catalogue = json.loads(Path("research/catalogue/byte-coverage.json").read_bytes())
for w in catalogue["windows"]:
    if w["start"] in (update, finish, perm):
        assert hashlib.sha256(bodies[w["start"]]).hexdigest() == w["target_body_sha256"]
        print(w["id"], "registered equal/total", w["raw_equal_bytes"], w["bytes"])
    if w["start"] < frames[small][0] and w["end"] > small:
        print("overlap", w["id"])

# Corrupt detached input records only. Decode again, without consulting hashes.
for name, va in [("minimum", 0x36ac211), ("prefix", 0x36ac224),
                 ("second-half", 0x36ac279), ("digest-length", 0x36ac374),
                 ("result-offset", 0x36ac3f3)]:
    damaged = bytearray(bodies[small])
    field = code[small][va]
    damaged[va-small+(field.imm_offset or field.disp_offset)] ^= 1
    altered = decode(small, bytes(damaged))
    try:
        bind(altered, True)
    except AssertionError as err:
        assert err.args[0][0] == hex(va)
        print("rejected", name, *err.args[0])
    else:
        raise AssertionError(name)
print("PASS")
