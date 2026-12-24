"""Static #115 tag-zero caller and summary binding. Run from repository root."""
from pathlib import Path
import csv
import hashlib
import json
import struct
import sys

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    sys.exit("assertions required")
target = Path("artifacts/node/115/hl-node")
digest = hashlib.sha256(target.read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", digest, "capstone", cs.__version__, "pyelftools", elftools.__version__)
stream = target.open("rb")
elf = ELFFile(stream)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def read(a, n):
    off, = elf.address_offsets(a, n)
    stream.seek(off)
    data = stream.read(n)
    assert len(data) == n
    return data


def table(a):
    return [a + d for d in struct.unpack("<5i", read(a, 20))]


rel = {slot: value for slot, kind, value in struct.iter_unpack(
    "<QQq", elf.get_section_by_name(".rela.dyn").data()) if kind == 8}
for slot, dest in [(0x64e6d20, 0x3beb980), (0x64e95d8, 0x448b800),
                   (0x64e4ea8, 0x4524e40), (0x64e00c0, 0x1681de0)]:
    assert rel[slot] == dest
    print(f"RELATIVE {slot:x} -> {dest:x}")

# The TSV locates records. Decode the actual pcrel/sdata4 fields separately.
starts = [0x2c32960, 0x5575680, 0x5575f60, 0x5b36980, 0x5b36e50,
          0x4479470, 0x3beb980, 0x448b800, 0x4716be0, 0x4524e40]
bodies = {}
with open("work/index/node-115-fde.tsv") as f:
    for row in csv.DictReader(f, delimiter="\t"):
        a = int(row["start_va"], 16)
        if a not in starts:
            continue
        rec = int(row["fde_va"], 16)
        size, back, delta, n = struct.unpack("<IIiI", read(rec, 16))
        assert size >= 12 and rec + 4 - back == int(row["cie_va"], 16)
        assert a == rec + 8 + delta and a+n == int(row["end_va"], 16)
        bodies[a] = read(a, n)
        print(f"FDE {rec:x} {a:x}..{a+n:x} {n}")
assert set(starts) == bodies.keys()


def decode(a, data):
    ins = {i.address: i for i in md.disasm(data, a)}
    assert sum(i.size for i in ins.values()) == len(data)
    return ins


def dest(i):
    if i.operands[0].type == cs.CS_OP_IMM:
        return i.operands[0].imm
    assert "rip" in i.op_str
    return i.address + i.size + i.disp


def sequence(ins, pc, *ops):
    for op in ops:
        i = ins[pc]
        assert i.mnemonic + " " + i.op_str == op, (hex(pc), i.mnemonic, i.op_str, op)
        pc += i.size
    return pc


def reachable(ins, entry, indirect, terminal):
    todo = [entry]
    seen = set()
    while todo:
        pc = todo.pop()
        if pc in seen:
            continue
        seen.add(pc)
        i = ins[pc]
        if i.mnemonic == "ret" or pc in terminal:
            continue
        if i.group(cs.CS_GRP_JUMP):
            todo.append(indirect[pc] if pc in indirect else dest(i))
            if i.mnemonic == "jmp":
                continue
        todo.append(pc+i.size)
    return seen


def selector(base, dispatcher):
    ins = decode(base, bodies[base])
    calls = [i for i in ins.values() if i.mnemonic == "call"
             and i.op_str == hex(dispatcher)]
    assert len(calls) == 5
    pc = base + 0xad
    for k, i in enumerate(calls):
        assert sequence(ins, pc, "mov rdi, r13", f"mov esi, {k}" if k else "xor esi, esi",
                        "mov rdx, r14") == i.address
        pc = sequence(ins, i.address+5, "test rax, rax", f"jne {base+0x150:#x}")
    assert base+0x150 in ins
    print(f"selector {base:x} tags0..4", *(f"{i.address:x}" for i in calls),
          f"nonzero -> {base+0x150:x}")

def path(a, data, offset):
    ins = decode(a, data)
    assert len(ins) == 466 and len(data) == 2269
    sequence(ins, a+0x4a5, "xor r14d, r14d", f"jmp {a+0x77c:#x}")
    sequence(ins, a+0x1aa, "mov rcx, r14", "add rcx, rax", f"jo {a+0x244:#x}")
    sequence(ins, a+0x255, "add r14, rax", "cmovo r14, rcx", "xor edi, edi")
    assert dest(ins[a+0x79]) == 0x64fdaf8
    assert dest(ins[a+0x8a]) == 0x64fda80
    jump = ins[a+0x1b]
    t = dest(jump)
    targets = table(t)
    assert [x-a for x in targets] == [43, 1127, 852, 1051, 640]
    sequence(ins, a+0x11, "mov rbx, rdx", "mov r15, rdi", "movzx eax, sil")
    sequence(ins, a+0x22, "movsxd rax, dword ptr [rcx + rax*4]", "add rax, rcx", "jmp rax")
    sequence(ins, targets[0], f"mov rbp, qword ptr [r15 + {offset+8:#x}]", "test rbp, rbp",
             f"je {a+0x4a5:#x}", f"mov r15, qword ptr [r15 + {offset:#x}]", "xor r14d, r14d")
    sequence(ins, a+0x65, "lea rdi, [r15 + 0x60]", "lea rsi, [rsp + 0x90]", "call 0x4716be0")
    sequence(ins, a+0x91, "cmove r13, rax", "lea r9, [r15 + 0x148]",
             "mov qword ptr [rsp], r15", "lea rdi, [rsp + 0x20]", "mov rsi, r13",
             "mov edx, 1", "mov ecx, 1")
    call = ins[a+0xb2]
    assert call.mnemonic == "call" and dest(call) == 0x64e6d20, "summary slot"
    sequence(ins, a+0xb8, "xorps xmm0, xmm0", "cvtsi2sd xmm0, qword ptr [rsp + 0x20]",
             "mulsd xmm0, qword ptr [r15 + 0x4e0]")
    for off in [0x1b9, 0x26b]:
        sequence(ins, a+off, "add r15, 0x510", "dec rbp", f"jne {a+0x50:#x}",
                 f"jmp {a+0x77c:#x}")
    sequence(ins, a+0x77c, "mov rax, r14")
    assert dest(ins[a+0x265]) == 0x64e4ea8
    assert dest(ins[a+0x7ec]) == 0x64e00c0
    pcs = reachable(ins, a, {a+0x29: targets[0]}, {a+0x7ec})
    assert {a+x for x in [0x71, 0xb2, 0x265, 0x77c, 0x7ec]} <= pcs
    print(f"dispatch {a:x} table={t:x} ctx={offset:x}/{offset+8:x} summary={call.address:x}",
          f"tag0 instructions={len(pcs)} bytes={sum(ins[x].size for x in pcs)}")
    for off in [0x2b, 0x3b, 0xb2, 0xbb, 0xc2, 0x265]:
        i = ins[a+off]
        print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")
    return {pc-a: ins[pc] for pc in pcs}


def compare(a, peer, ref):
    assert peer.keys() == ref.keys()
    changes = {}
    for off, i in peer.items():
        j = ref[off]
        assert i.size == j.size and i.mnemonic == j.mnemonic
        diff = [k for k in range(i.size) if i.bytes[k] != j.bytes[k]]
        if not diff:
            continue
        if off in (0x2b, 0x3b):
            kind = "context"
        elif "rip" in i.op_str:
            kind = "rip"
            if off == 0x25e:
                assert dest(i) == 0x64aa3b0 and dest(j) == 0x644d660
                assert rel[dest(i)] == rel[dest(j)] == 0x435910
                assert read(dest(i)+8, 16) == read(dest(j)+8, 16)
            elif off != 0x1b:
                assert dest(i) == dest(j), (hex(off), hex(dest(i)), hex(dest(j)))
        else:
            assert i.mnemonic == "call" and dest(i) == dest(j)
            kind = "direct"
        k = i.imm_offset if kind == "direct" else i.disp_offset
        assert all(k <= x < k+4 for x in diff)
        changes[kind] = changes.get(kind, 0) + len(diff)
    full = sum(x != y for x,y in zip(bodies[a], bodies[0x2c32960]))
    print(f"peer {a:x} vs 2c32960 raw differences {full}/2269, tag0 {sum(changes.values())}", changes)


assert read(0x435910, 18) == b"l1/src/qtys/mod.rs"
assert struct.unpack("<QII", read(0x64aa3b8, 16)) == (18, 834, 1)
print("overflow Location 64aa3b0 -> l1/src/qtys/mod.rs:834:1")
ref = path(0x2c32960, bodies[0x2c32960], 0x7c8)
for base, a, offset in [(0x5b36e50, 0x5575680, 0x7c8), (0x5b36980, 0x5575f60, 0x1338)]:
    selector(base, a)
    compare(a, path(a, bodies[a], offset), ref)

# Existing independent object evidence connects the opaque symbol to the slot.
prior = Path(__file__).resolve().parent.parent / "RE-007-node115-risk-ntl-value-readers"
record = json.loads((prior / "records.json").read_text())["records"][0]
probe = (prior / "bodies.bin").read_bytes()[:277]
assert hashlib.sha256(probe).hexdigest() == record["source_body_sha256"]
reader = bodies[0x4479470]
fields = record["relocations"]
covered = {r["offset"]+i for r in fields for i in range(r["width"])}
diff = {i for i in range(277) if reader[i] != probe[i]}
assert len(diff) == 59 and diff <= covered
edge, = [r for r in fields if "opaque12user_summary" in r["symbol"]]
assert (edge["offset"], edge["kind"], edge["addend"]) == (82, 9, -4)
anchor = decode(0x4479470, reader)
assert dest(anchor[0x44794c0]) == 0x64e6d20
sequence(anchor, 0x44794bb, "xor edx, edx")
print("4479470 raw differences", len(diff), "of 277 within", len(covered),
      "relocation bytes; GOTPCREL +82", edge["symbol"], probe[80:86].hex(), reader[80:86].hex())

fold = decode(0x3beb980, bodies[0x3beb980])
sequence(fold, 0x3beb991, "mov r15d, edx")
sequence(fold, 0x3beba23, "mov rsi, qword ptr [rsi + 0x48]")
sequence(fold, 0x3beba83, "mov qword ptr [rsp], rsi", "mov dword ptr [rsp + 0x14], r15d")
sequence(fold, 0x3bebc25, "mov r15d, dword ptr [rsp + 0x14]")
sequence(fold, 0x3bebb13, "test r15b, r15b", "jne 0x3bebb21", "cmp dword ptr [rdx], 0")
sequence(fold, 0x3beba6d, "movzx ecx, cl", "mov dword ptr [rsp + 0x1c], ecx",
         "movzx ecx, r8b", "mov dword ptr [rsp + 0x18], ecx")
sequence(fold, 0x3bebb9e, "mov ecx, dword ptr [rsp + 0x1c]", "mov r8d, dword ptr [rsp + 0x18]")
assert dest(fold[0x3bebbaf]) == 0x64e95d8
sequence(fold, 0x3bebbd7, "mov rcx, qword ptr [rsp + 0x88]")
sequence(fold, 0x3bebbef, "mov rax, rsi", "add rax, rcx", "jo 0x3bebc43",
         "mov qword ptr [rsp], rax")
sequence(fold, 0x3bebd09, "mov rcx, qword ptr [rsp]", "mov qword ptr [rax], rcx")
position = decode(0x448b800, bodies[0x448b800])
sequence(position, 0x448b834, "movzx eax, cl")
assert dest(position[0x448b837]) == 0x7cf4cc
sequence(position, 0x448b83e, "movsxd rdx, dword ptr [rcx + rax*4]", "add rdx, rcx", "jmp rdx")
sequence(position, 0x448b908, "mov qword ptr [rbx + 8], r14")
for mode in (1, 4):
    entry = table(0x7cf4cc)[mode]
    pcs = reachable(position, 0x448b800, {0x448b845: entry}, {0x448b92f})
    uses = sorted(x for x in pcs if "r8" in position[x].op_str)
    assert uses == ([0x448b86d] if mode == 4 else [])
    assert 0x448b908 in pcs
    print(f"3bebbaf -> 448b800 mode={mode} arm={entry:x} R8 uses={[hex(x) for x in uses]}")

# Damage only private input copies. No digest guard inside path().
for name, off, reason in [("slot", 0xb4, "summary slot"), ("array", 0x3e, "mov r15"),
                          ("word", 0xc1, "cvtsi2sd")]:
    bad = bytearray(bodies[0x5575f60])
    bad[off] ^= 8
    try:
        path(0x5575f60, bytes(bad), 0x1338)
    except AssertionError as error:
        assert reason in str(error), error
        print(f"rejected {name} at {0x5575f60+off:x}", error)
    else:
        raise AssertionError(name)
