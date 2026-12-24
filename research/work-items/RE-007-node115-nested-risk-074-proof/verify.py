"""RE-007 #3916. Static node 115 dispatch, cap resolution and apply bindings."""
import hashlib
import struct
import sys
from pathlib import Path

import capstone as cs
from capstone.x86_const import X86_REG_RIP
from elftools.elf.elffile import ELFFile

root = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(root / "tools"))
from fde_extents import eh_frame_records

digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
path = root / "artifacts/node/115/hl-node"
data = path.read_bytes()


def require(ok, label):
    if not ok:
        raise ValueError(label)


require(hashlib.sha256(data).hexdigest() == digest, "target")
print("node115", digest, "capstone", cs.__version__)
with path.open("rb") as stream:
    elf = ELFFile(stream)
    sections = [elf.get_section_by_name(n).header for n in (".text", ".rodata")]
    rela = elf.get_section_by_name(".rela.dyn").data()


def read(va, size):
    for sec in sections:
        start = va - sec.sh_addr
        if 0 <= start <= sec.sh_size - size:
            pos = start + sec.sh_offset
            return data[pos:pos + size]
    raise ValueError("section")


ends = {r["start"]: r["end"] for r in eh_frame_records(data)[1]}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def body(a, n):
    require(ends[a] == a + n, "FDE")
    result = {i.address - a: i for i in md.disasm(read(a, n), a)}
    require(sum(i.size for i in result.values()) == n, "decode")
    return result


def sequence(d, off, lines):
    for expected in lines.splitlines():
        i = d[off]
        actual = (i.mnemonic + " " + i.op_str).strip()
        require(actual == expected, f"{i.address:#x} {actual} != {expected}")
        off += i.size
    return off


def rip(i):
    require(any(o.type == cs.CS_OP_MEM and o.mem.base == X86_REG_RIP
                for o in i.operands), "rip")
    return i.address + i.size + i.disp


def table_slot(raw, table, dest):
    require(table + struct.unpack("<i", raw)[0] == dest, "tag 7 destination")


def got(i, raw, target):
    slot = rip(i)
    require(i.mnemonic == "call" and
            [(info, v) for p, info, v in struct.iter_unpack("<QQq", raw)
             if p == slot] == [(8, target)], "GOT target")
    return slot


def reject(name, reason, fn, *args):
    try:
        fn(*args)
    except ValueError as exc:
        require(str(exc) == reason, "unexpected control failure")
        print("REJECT", name, reason)
    else:
        raise ValueError("accepted " + name)


def guard(g):
    d = body(g, 530)
    sequence(d, 0xe, f"""mov rbx, rdi
mov r12, qword ptr [rsi + 0x18]
cmp r12, 0x2710
jbe {g + 0x6f:#x}
mov word ptr [rbx], 0x158""")
    sequence(d, 0x6f, """movups xmm0, xmmword ptr [rsi]
movups xmm1, xmmword ptr [rsi + 0x10]
movups xmmword ptr [rbx + 0x18], xmm1
movups xmmword ptr [rbx + 8], xmm0
mov word ptr [rbx], 0x1a2""")


def dispatch(a, n, g, r, apply):
    d = body(a, n)
    initial = rip(d[0x39])
    table_slot(read(initial + 7*4, 4), initial, a + 0x1c6)
    for start in (0xa79, 0x1131):
        sequence(d, start, """mov r10, qword ptr [rsp + 0x10]
movzx eax, byte ptr [r10]""")
        i = d[start + 9]
        require(i.mnemonic == "lea" and i.op_str.startswith("rcx,"), "table base")
        table = rip(i)
        sequence(d, start + 16, """movsxd rax, dword ptr [rcx + rax*4]
add rax, rcx
jmp rax""")
        table_slot(read(table + 7*4, 4), table, a + 0x1953)
    # Check every instruction in the arm, including the intervening drop flags.
    flags = ("mov al, 1\nmov dword ptr [rsp + 0x30], eax\n"
             "mov al, 1\nmov dword ptr [rsp + 0xc], eax\n"
             "mov al, 1\nmov dword ptr [rsp + 0x68], eax\n"
             "mov al, 1\nmov dword ptr [rsp + 0x2c], eax\n"
             "mov al, 1\nmov dword ptr [rsp + 0x28], eax\n"
             "mov bl, 1\nmov r13b, 1\nmov r14b, 1")
    fail = a + (0x3562 if n == 23689 else 0x3580)
    base = d[0x1a87].disp - 8
    end = sequence(d, 0x1953, f"""movdqu xmm0, xmmword ptr [r10 + 8]
movdqu xmm1, xmmword ptr [r10 + 0x18]
movdqa xmmword ptr [rsp + 0x4a0], xmm1
movdqa xmmword ptr [rsp + 0x490], xmm0
mov al, 1
mov dword ptr [rsp + 0x1c], eax
mov dword ptr [rsp + 0x38], 0
lea rdi, [rsp + 0xf0]
lea rsi, [rsp + 0x490]
{flags}
call {g:#x}
movzx eax, word ptr [rsp + 0xf0]
cmp eax, 0x1a2
jne {a+0x2b51:#x}
movdqu xmm0, xmmword ptr [rsp + 0xf8]
movdqu xmm1, xmmword ptr [rsp + 0x108]
movdqu xmmword ptr [rsp + 0x1a6], xmm1
movdqu xmmword ptr [rsp + 0x196], xmm0
movdqa xmmword ptr [rsp + 0x4b0], xmm0
movdqa xmmword ptr [rsp + 0x4c0], xmm1
mov dword ptr [rsp + 0x38], 0
lea rdi, [rsp + 0x70]
lea rdx, [rsp + 0x4b0]
{flags}
mov rsi, qword ptr [rsp + 0x50]
call {r:#x}
movzx eax, word ptr [rsp + 0x70]
cmp eax, 0x1a2
jne {fail:#x}
movdqu xmm0, xmmword ptr [rsp + 0x78]
movdqu xmm1, xmmword ptr [rsp + 0x88]
movdqu xmmword ptr [rsp + 0x266], xmm1
movdqa xmmword ptr [rsp + 0x4d0], xmm0
movdqa xmmword ptr [rsp + 0x4e0], xmm1
mov rax, qword ptr [rsp + 0x50]
mov rdi, qword ptr [rax + {base+8:#x}]
mov rsi, qword ptr [rax + {base+16:#x}]
mov dword ptr [rsp + 0x38], 0
lea rdx, [rsp + 0x4d0]
{flags}
call {apply:#x}""")
    require(end == 0x1ad0 and fail-a in d and 0x2b51 in d, "branch boundary")
    guard(g)
    body(apply, 834)
    print(f"dispatch={a:#x} table={table:#x} guard={g:#x} resolve={r:#x} "
          f"apply={apply:#x} vector={base:#x} exits={a+0x2b51:#x},{fail:#x}")
    return base, table


def bind(d, base):
    require(d[0xa3].mnemonic == "add" and
            d[0xa3].op_str == f"qword ptr [rsp + 8], {base:#x}", "vector mismatch")


def vector_flow(d):
    # Overapproximate normal flow with fallthrough even for diverging calls.
    preds = {o: set() for o in d}
    for off, i in d.items():
        if i.group(cs.CS_GRP_JUMP):
            preds[i.operands[0].imm - d[0].address].add(off)
        if i.mnemonic not in ("jmp", "ret", "ud2") and off+i.size in preds:
            preds[off+i.size].add(off)

    def ancestors(stop):
        seen, todo = set(), [0x263]
        while todo:
            o = todo.pop()
            if o not in seen and o != stop:
                seen.add(o)
                todo.extend(preds[o])
        return seen

    require(0 in ancestors(None), "lookup unreachable")
    for o in (0x11, 0xa3, 0xac):
        require(0 not in ancestors(o), "bypass vector setup")
    for o in ancestors(0xac):
        i = d[o]
        for op in i.operands:
            if op.type == cs.CS_OP_MEM and op.access & cs.CS_AC_WRITE:
                mem = op.mem
                if i.reg_name(mem.base) == "rsp" and not mem.index:
                    require(mem.disp >= 16 or mem.disp + op.size <= 8, "vector overwrite")
        require(not any(i.reg_name(reg) in ("r13", "r13d", "r13w", "r13b")
                        for reg in i.regs_access()[1]), "row output pointer clobber")


def resolve(a, base):
    d = body(a, 2691)
    bind(d, base)
    vector_flow(d)
    sequence(d, 0x11, """mov qword ptr [rsp + 8], rsi
mov qword ptr [rsp + 0x10], rdi""")
    sequence(d, 0x40, """mov rdi, qword ptr [rdx]
mov rcx, qword ptr [rdx + 8]
mov rsi, qword ptr [rdx + 0x10]
mov rdx, qword ptr [rdx + 0x18]""")
    sequence(d, 0xac, "lea r13, [rsp + 0x80]")
    sequence(d, 0x260, """mov rdi, r13
mov rsi, qword ptr [rsp + 8]
mov rdx, r15""")
    sequence(d, 0x271, f"""movzx eax, word ptr [rsp + 0x80]
cmp eax, 0x1a2
jne {a+0x3fa:#x}
mov r12, qword ptr [rsp + 0x88]
mov rsi, qword ptr [rsp + 0x68]
mov rdx, qword ptr [rsp + 0x70]
mov rdi, r13
mov rcx, r12""")
    sequence(d, 0x2a2, f"""movzx eax, word ptr [rsp + 0x80]
cmp eax, 0x1a2
jne {a+0x3fa:#x}
mov r15, qword ptr [rsp + 0x88]
cmp r14, 1
jne {a+0x390:#x}
movabs rax, 0xccccccccccccccc
cmp rbp, rax
jae {a+0x6f2:#x}
cmp rbp, 0xf4240
jb {a+0x974:#x}
mov rdi, r12
mov rsi, r15""")
    slots = [got(d[o], rela, t) for o, t in
             [(0x26b, 0x446af70), (0x29c, 0x421a8b0), (0x2ed, 0x4485840)]]
    sequence(d, 0x2f3, f"""cmp rax, 1
jne {a+0x5a6:#x}
xorps xmm0, xmm0
cvtsi2sd xmm0, rdx""")
    require(d[0x305].mnemonic == "mulsd" and
            read(rip(d[0x305]), 8) == struct.pack("<d", 0.5), "half")
    sequence(d, 0x380, f"""cmp rbp, rcx
jge {a+0x392:#x}
jmp {a+0x5a6:#x}""")
    sequence(d, 0x392, """lea rdi, [rsp + 0xf0]
mov rsi, r15
mov rcx, rbp""")
    sequence(d, 0x6c7, """movupd xmm0, xmmword ptr [rsp + 0xf0]
movupd xmm1, xmmword ptr [rsp + 0x100]
mov rax, qword ptr [rsp + 0x10]
movupd xmmword ptr [rax + 0x18], xmm1
movupd xmmword ptr [rax + 8], xmm0
mov word ptr [rax], 0x1a2""")
    print(f"oracle-call={a+0x2ed:#x} GOT", *map(hex, slots),
          "sha256", hashlib.sha256(read(a, 2691)).hexdigest())
    return d


def compare(ref, peer):
    require(list(ref) == list(peer), "instruction boundaries")
    counts = dict(rip_same=0, literal=0, helper=0, state=0)
    changed = {}
    for off, x in ref.items():
        y = peer[off]
        if x.group(cs.CS_GRP_JUMP):
            require(x.operands[0].imm - ref[0].address in ref, "branch target")
        if x.bytes == y.bytes:
            continue
        delta = [k for k, (u, v) in enumerate(zip(x.bytes, y.bytes)) if u != v]
        field = x.imm_offset
        if "rip" in x.op_str:
            field = x.disp_offset
            kind = "rip_same"
            if rip(x) != rip(y):
                kind = "literal"
                require(off in (0x5c0, 0x5cb, 0x5d6, 0x5e1, 0x98e, 0x999)
                        and read(rip(x), 16) == read(rip(y), 16), "literal")
        elif x.mnemonic == "call":
            kind = "helper"
            left, right = x.operands[0].imm, y.operands[0].imm
            require((left in ends and right in ends) or left == right == 0x63f0a50, "helper FDE or PLT")
            changed.setdefault((left, right), []).append(hex(off))
        else:
            require(off == 0xa3, f"unexpected change {off:#x} {x.mnemonic} {x.op_str}")
            kind = "state"
        require(field and x.size == y.size and
                all(field <= k < field+4 for k in delta), "non-field delta")
        counts[kind] += len(delta)
    print(f"vs {ref[0].address:#x} raw equal={2691-sum(counts.values())}/2691",
          "different bytes", counts)
    for (l, r), offsets in changed.items():
        print(f"  direct {l:#x}->{r:#x}", ",".join(offsets))


for addr, size in [(0x446af70, 254), (0x421a8b0, 284), (0x45547e0, 289)]:
    body(addr, size)
oracle = body(0x4485840, 351)
sequence(oracle, 0xef, "call 0x45547e0")
probe = (Path(__file__).resolve().parent.parent /
         "RE-007-node115-risk-oracle-scaled-value/bodies.bin").read_bytes()
require(len(probe) == 351, "probe extent")
diff = [i for i, (x, y) in enumerate(zip(probe, read(0x4485840, 351))) if x != y]
require(len(diff) == 10 and all(any(o <= i < o+4 for o in (240, 341, 347))
                                for i in diff), "probe differences")
print("scaled_value probe 341/351 raw equal, differing offsets", diff)
rows = [
    (0x2c47660, 23689, 0x24a4e60, 0x2c4efa0, 0x2c44900),
    (0x55aca20, 23803, 0x57c8590, 0x55bbaf0, 0x55a6f90),
    (0x55b2720, 23803, 0x57c8590, 0x55bc580, 0x55a6f90),
]
results = []
for row in rows:
    base, table = dispatch(*row)
    d = resolve(row[3], base)
    if results:
        compare(results[0][0], d)
    results.append((d, base))

reject("other layout", "vector mismatch", bind, d, results[1][1])
reject("neighbor table entry", "tag 7 destination", table_slot,
       read(table + 6*4, 4), table, rows[-1][0] + 0x1953)
bad = bytearray(rela)
slot = rip(d[0x2ed])
record = next(k for k, (p, _, _) in enumerate(struct.iter_unpack("<QQq", rela))
              if p == slot)
bad[record*24 + 16] ^= 1
reject("flipped RELATIVE addend", "GOT target", got, d[0x2ed], bad, 0x4485840)
