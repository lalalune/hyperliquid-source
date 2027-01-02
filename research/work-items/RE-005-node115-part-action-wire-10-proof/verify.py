"""Static #115 CFG checks plus a differential probe of the source crate."""
import csv
import hashlib
import io
import subprocess
import sys
from pathlib import Path

import capstone as cs
import elftools
from elftools.dwarf.callframe import CallFrameInfo
from elftools.elf.elffile import ELFFile

if not __debug__:
    sys.exit("assertions required")
packet = Path(__file__).resolve().parent
crate = Path("src/node115-twap-cancel-signing-input")
work = Path("work/aw10")
work.mkdir(parents=True, exist_ok=True)
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
node = open("artifacts/node/115/hl-node", "rb")
assert hashlib.file_digest(node, "sha256").hexdigest() == digest
print("RE-005 #3912 Linux AMD64 #115", digest)
print("Python", sys.version.split()[0], "capstone", cs.__version__, "pyelftools", elftools.__version__)
elf = ELFFile(node)
eh = elf.get_section_by_name(".eh_frame")
frames = CallFrameInfo(io.BytesIO(eh.data()), eh.data_size, eh["sh_addr"],
                       elf.get_dwarf_info().structs, for_eh_frame=True)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
writer = 0x3d517e0
caller = 0x46abec0
wide = [0x3d51d10, 0x3d51f40, 0x3d520d0]
starts = [caller, writer, *wide]
ins = {}
with open("work/index/node-115-fde.tsv") as f:
    for row in csv.DictReader(f, delimiter="\t"):
        a = int(row["start_va"], 16)
        if a not in starts:
            continue
        frame = frames._parse_entry_at(int(row["fde_va"], 16) - eh["sh_addr"])
        end = int(row["end_va"], 16)
        assert (frame["initial_location"], frame["address_range"]) == (a, end-a)
        node.seek(next(elf.address_offsets(a, end-a)))
        body = node.read(end-a)
        local = {i.address: i for i in md.disasm(body, a)}
        assert sum(i.size for i in local.values()) == len(body) == end-a
        seen, todo = set(), [a]
        while todo:
            pc = todo.pop()
            if pc in seen:
                continue
            seen.add(pc)
            i = local[pc]
            if i.group(cs.CS_GRP_JUMP):
                assert i.operands[0].type == cs.CS_OP_IMM
                todo.append(i.operands[0].imm)
            if i.mnemonic not in ("jmp", "ret"):
                todo.append(pc+i.size)
        assert seen == local.keys()
        ins.update(local)
        print(f"FDE {a:x}..{end:x} bytes={len(body)} CFG={len(seen)}", hashlib.sha256(body).hexdigest())


def op(pc):
    i = ins[pc]
    return (i.mnemonic + " " + i.op_str).strip()


def check(pc, *ops):
    if not ops:
        raise ValueError("check requires at least one expected op")
    for wanted in ops:
        assert op(pc) == wanted, (hex(pc), op(pc), wanted)
        i = ins[pc]
        print(f"{pc:x} {i.bytes.hex():20} {wanted}")
        pc += i.size


def imm(pc):
    operand = ins[pc].operands[-1]
    assert operand.type == cs.CS_OP_IMM
    return operand.imm & ((1 << 64)-1)


check(0x46abed7, "movabs r15, 0x8000000000000000")
for site, load in [(0x46abf99, "mov edx, dword ptr [r12 + 8]"), (0x46abfd4, "mov rdx, qword ptr [r12]")]:
    check(site, load, "mov rdi, rsp", "mov rsi, r14", "call 0x3d517e0",
          "mov rax, qword ptr [rsp]", "cmp rax, 2", "jne 0x46abff6")
check(0x46abff6, "mov rdx, qword ptr [rsp + 8]", "mov qword ptr [rbx], r15",
      "mov qword ptr [rbx + 8], rax", "mov qword ptr [rbx + 0x10], rdx")
check(0x3d517f0, "cmp rdx, 0x100", "jae 0x3d5183c", "mov r14, qword ptr [rsi]",
      "mov rsi, qword ptr [r14 + 0x10]", "cmp qword ptr [r14], rsi", "je 0x3d518b3")
check(0x3d51810, "test dl, dl", "js 0x3d51918")
check(0x3d51825, "mov byte ptr [rax + rsi], dl", "inc qword ptr [r14 + 0x10]")
check(0x3d5183c, "cmp rdx, 0x10000", "jae 0x3d5185b")
check(0x3d5185b, "mov rax, rdx", "shr rax, 0x20", "jne 0x3d5187a")
check(0x3d51891, "movabs rcx, 0x2600000003", "mov qword ptr [rbx + 8], rcx", "mov qword ptr [rbx], rax")
check(0x3d518e0, "call 0x43bd550", "cmp byte ptr [rsp + 8], 0", "je 0x3d518fa",
      "test r12b, r12b", "js 0x3d51962", "mov qword ptr [rbx], 0", "jmp 0x3d5194f")
check(0x3d51925, "mov byte ptr [rax + rsi], 0xcc", "mov r15, qword ptr [r14]",
      "mov rax, qword ptr [r14 + 0x10]", "lea rsi, [rax + 1]", "mov qword ptr [r14 + 0x10], rsi",
      "cmp r15, rsi", "jne 0x3d519ba", "add rax, 2", "mov r13d, 1", "cmp rax, rsi",
      "jae 0x3d51967", "mov qword ptr [rbx], r13", "movabs rax, 0x2600000003",
      "mov qword ptr [rbx + 8], rax", "jmp 0x3d518a2", "xor r13d, r13d", "jmp 0x3d5194c")
check(0x3d5199b, "call 0x43bd550", "cmp dword ptr [rsp + 8], 1", "je 0x3d5194c")
check(0x3d519c3, "mov byte ptr [rax + rsi], dl", "inc qword ptr [r14 + 0x10]")
# Helper tuples give both reservation edges and their common status return.
markers = [None, imm(0x3d51925)]
widths = [0, 1]
for index, (call, first, marker, test, data, fail, done, swap) in enumerate([
    (0x3d5184a, 0x3d51d24, 0x3d51d37, 0x3d51d50, 0x3d51d9c, 0x3d51e1d, 0x3d51de0, 0x3d51dc9),
    (0x3d51869, 0x3d51f54, 0x3d51f67, 0x3d51f80, 0x3d51fcc, 0x3d5204b, 0x3d5200e, 0x3d51ff9),
    (0x3d51880, 0x3d520e5, 0x3d520f8, 0x3d52111, 0x3d5215e, 0x3d521e1, 0x3d521a2, 0x3d5218c),
]):
    check(call, f"call {wide[index]:#x}", "cmp rax, 2", "jne 0x3d51891")
    check(first-3, "cmp rbx, rax", f"je {imm(first):#x}")
    assert first < marker < data < done < imm(first) < fail
    check(marker, f"mov byte ptr [rcx + rax], {0xcd+index:#x}")
    if index:
        check(marker+4, "mov rax, qword ptr [rdi]", "mov rcx, qword ptr [rdi + 0x10]",
              "lea r9, [rcx + 1]", "mov qword ptr [rdi + 0x10], r9", "mov rdx, rax", "sub rdx, r9")
    else:
        check(marker+4, "mov rcx, qword ptr [rdi]", "mov rdx, qword ptr [rdi + 0x10]",
              "lea rax, [rdx + 1]", "mov qword ptr [rdi + 0x10], rax", "mov r8, rcx", "sub r8, rax")
    width = 2 << index
    check(test, f"cmp {'rdx' if index else 'r8'}, {width-1}", f"ja {swap:#x}",
          f"add {'rcx' if index else 'rdx'}, {width+1}", "mov r14d, 1")
    check(data, "call 0x43bd550", "cmp dword ptr [rsp], 1", f"je {done:#x}")
    check(fail, "call 0x43bd550", "cmp dword ptr [rsp], 1", f"jne {fail+16:#x}",
          "xor r14d, r14d", f"jmp {done:#x}")
    check(swap, ["rol si, 8", "bswap esi", "bswap rsi"][index])
    check(done-11, f"add qword ptr [rdi + 0x10], {width}", "mov r14d, 2", "mov rax, r14")
    markers.append(imm(marker))
    widths.append(imm(test)+1)

# A bad status immediate still decodes, but must fail the operand check
# independently of the ELF digest. Work only on a private instruction copy.
pc = 0x3d51941
original = ins[pc]
bad = bytearray(original.bytes)
bad[-4] ^= 1
ins[pc] = next(md.disasm(bytes(bad), pc))
try:
    check(pc, "mov r13d, 1")
except AssertionError as error:
    print("corrupt instruction rejected", bad.hex(), error)
else:
    raise AssertionError("accepted data failure as marker failure")
finally:
    ins[pc] = original

target = work / "target"
subprocess.run(["cargo", "+1.95.0", "test", "-j2", "--locked", "--offline", "--release",
                "--test", "cancel_writer", "--manifest-path", crate / "Cargo.toml",
                "--target-dir", target], check=True, stdout=subprocess.PIPE)
print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
probe = work / "probe"
subprocess.run(["rustc", "+1.95.0", "--edition=2021", packet / "probe.rs", "-O",
                "-o", probe], check=True)
limits = [128, imm(0x3d517f0), imm(0x3d5183c), 1 << imm(0x3d5185e), 1 << 64]
cases = [(n, space) for n in [*range(257), 0x1234, 65535, 65536, 0x12345678,
                              2**32-1, 2**32, 0x123456789abcdef0, 2**64-1]
         for space in range(11)]
output = subprocess.check_output([probe], text=True,
                                 input="".join(f"{n} {space}\n" for n, space in cases)).splitlines()
counts = [0, 0, 0]
for (n, space), line in zip(cases, output, strict=True):
    k = next(i for i, limit in enumerate(limits) if n < limit)
    width = widths[k]
    stage = 0 if space == 0 else 1 if space <= width else 2
    counts[stage] += 1
    buf = bytearray([0x5a]*12)
    if stage:
        buf[1] = markers[k] if width else n
    if stage == 2 and width:
        buf[2:2+width] = n.to_bytes(width, "big")
    used = width+1 if stage == 2 else stage
    detail = imm(0x3d51891 if width > 1 else 0x3d5194f)
    status = "ok" if stage == 2 else f"[{imm(0x46abed7):x}, {stage}, {detail:x}]"
    expected = f"{used} {status} [" + ", ".join(f"{v:02x}" for v in buf) + "]"
    assert line == expected, (n, space, line, expected)
    if n in (127, 128, 256, 65536, 2**32) and space in (0, width, width+1):
        print(n, space, line)
print("Rust cases", len(output), "marker failure/data failure/success", counts, "mismatches 0")
