"""Static ELF checks for the RandomAccessFileReader direct I/O decision."""
import hashlib
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("run without -O")
packet = Path(__file__).resolve().parent
target = Path("artifacts/node/115/hl-node")
digest = hashlib.sha256(target.read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", digest, "capstone", capstone.__version__)
stream = target.open("rb")
elf = ELFFile(stream)
section = elf.get_section_by_name
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def read(va, size):
    stream.seek(next(elf.address_offsets(va, size)))
    data = stream.read(size)
    assert len(data) == size
    return data


hdr = section(".eh_frame_hdr")
base = hdr["sh_addr"]
data = hdr.data()
assert data[:4] == bytes([1, 27, 3, 59])
count = struct.unpack_from("<I", data, 8)[0]
entries = dict((base + a, base + b) for a, b in
               struct.iter_unpack("<ii", data[12:12 + count * 8]))
ins = {}


def body(start, end):
    fde = entries[start]
    size, back, delta, length = struct.unpack("<IIiI", read(fde, 16))
    cie = fde + 4 - back
    assert cie in (0xca6ed8, 0x13d7108) and size >= 12
    assert fde + 8 + delta == start and start + length == end
    code = list(md.disasm(read(start, length), start))
    assert code[-1].address + code[-1].size == end
    ins.update((i.address, i) for i in code)
    print(f"FDE {fde:x} [{start:x},{end:x})")


for bounds in [(0x5d46820, 0x5d483a3), (0x60030e0, 0x60038d3),
               (0x60228e0, 0x60229c6), (0x6043b50, 0x604566a),
               (0x5d44d80, 0x5d44d8e), (0x5d44d90, 0x5d44d9e),
               (0x6017060, 0x6017069), (0x6017070, 0x6017079),
               (0x6021990, 0x6021c43)]:
    body(*bounds)


def constructor_paths():
    # Enumerate normal paths, treating calls as fallthrough except stack failure.
    pending = [(0x60228e0, ())]
    returns = 0
    while pending:
        pc, path = pending.pop()
        assert 0x60228e0 <= pc < 0x60229c6 and pc not in path
        i = ins[pc]
        path += (pc,)
        if i.mnemonic == "ret":
            assert all(store in path for store in (0x602291f, 0x6022955, 0x6022958))
            returns += 1
            continue
        if pc == 0x60229c1:
            assert (i.mnemonic, i.op_str) == ("call", "0x63f0d70")
            continue
        if i.group(capstone.CS_GRP_JUMP):
            assert i.operands[0].type == capstone.CS_OP_IMM
            pending.append((i.operands[0].imm, path))
            if i.mnemonic == "jmp":
                continue
        pending.append((pc + i.size, path))
    assert returns == 4
    print("constructor normal CFG paths through all three stores", returns)


constructor_paths()


def trace(pc, expected):
    start = pc
    for op in expected.split("|"):
        i = ins[pc]
        actual = (i.mnemonic + " " + i.op_str).strip()
        assert actual == op, (hex(pc), actual, op)
        if i.group(capstone.CS_GRP_JUMP) and i.operands[0].type == capstone.CS_OP_IMM:
            assert i.operands[0].imm in ins
        pc += i.size
    print(f"{start:x} {read(start, pc-start).hex()} {expected}")


rela = bytearray(section(".rela.dyn").data())
positions = {off: n * 24 for n, (off, info, value) in
             enumerate(struct.iter_unpack("<QQq", rela))}


def relative(slot):
    off, info, value = struct.unpack_from("<QQq", rela, positions[slot])
    assert info == 8 and slot == off
    return value


def rip(pc):
    i = ins[pc]
    m = i.operands[1].mem
    assert i.mnemonic == "lea" and i.reg_name(m.base) == "rip"
    return pc + i.size + m.disp


def table(pc, name, methods):
    ap = rip(pc) + 16
    assert read(ap - 16, 8) == bytes(8)
    rtti = relative(ap - 8)
    label = relative(rtti + 8)
    assert read(label, len(name)+1) == name.encode() + b"\0"
    print(f"{name} name={label:x} RTTI={rtti:x} ap={ap:x}")
    for offset, method in zip((56, 64), methods):
        assert relative(ap + offset) == method and method in ins
        print(f"RELATIVE {ap+offset:x} -> {method:x}")
    return ap


trace(0x600348a,
      "mov rbp, rax|mov rax, qword ptr [rsp + 8]|mov ecx, 0x1000|cmp byte ptr [rax + 2], 0|"
      "jne 0x6003730|mov r8, qword ptr [rsp + 8]|mov edx, ebx|mov rsi, r14|mov rdi, rbp|"
      "call 0x60228e0|mov rax, qword ptr [rsp + 0x18]|mov rdi, qword ptr [rax]|"
      "mov qword ptr [rax], rbp")
trace(0x600373c, "call 0x6021990|mov rcx, rax|jmp 0x60034a1")
trace(0x60228ed, "mov r13, r8|push r12|mov r12, rcx|push rbp|push rbx|mov rbx, rdi")
trace(0x6022910,
      "lea rax, [rip + 0x4ae591]|mov qword ptr [rsp], rbp|add rax, 0x10|"
      "mov qword ptr [rdi], rax")
trace(0x602294c,
      "movzx eax, byte ptr [r13 + 2]|mov dword ptr [rbx + 0x28], r14d|"
      "mov byte ptr [rbx + 0x2c], al|mov qword ptr [rbx + 0x30], r12")
posix = table(0x6022910, "N7rocksdb21PosixRandomAccessFileE", (0x6017060, 0x6017070))
trace(0x6017060, "endbr64|movzx eax, byte ptr [rdi + 0x2c]|ret")
trace(0x6017070, "endbr64|mov rax, qword ptr [rdi + 0x30]|ret")
trace(0x5d46bf1,
      "mov rcx, qword ptr [rbp - 0x5a0]|mov rax, qword ptr [rbp - 0x590]|"
      "mov qword ptr [rbp - 0x590], 0|mov qword ptr [rcx + 0x20], rax|"
      "mov qword ptr [rcx + 0x28], rax|lea rax, [rip + 0x789ecf]|"
      "mov qword ptr [rcx + 0x18], 0|add rax, 0x10|movups xmmword ptr [rcx + 0x30], xmm0|"
      "mov qword ptr [rcx + 0x10], rax")
table(0x5d46c12, "N7rocksdb32FSRandomAccessFileTracingWrapperE", (0x5d44d80, 0x5d44d90))
for pc, slot in [(0x5d44d80, 56), (0x5d44d90, 64)]:
    trace(pc, f"endbr64|mov rdi, qword ptr [rdi + 0x10]|mov rax, qword ptr [rdi]|jmp qword ptr [rax + {slot:#x}]")
trace(0x6043b61, "mov rbx, rsi|sub rsp, 0x218|mov qword ptr [rbp - 0x1c8], rcx")
trace(0x6043b88, "mov qword ptr [rbp - 0x198], r8")
for pc, slot in [(0x6043e0a, 56), (0x6043e2e, 64)]:
    trace(pc, f"mov rax, qword ptr [rbx]|test rax, rax|je {pc+18:#x}|cmp byte ptr [rax + 0x68], 0|lea rdi, [rbx + 0x10]|jne {pc+22:#x}|mov rdi, qword ptr [rbx + 0x20]|mov rax, qword ptr [rdi]|call qword ptr [rax + {slot:#x}]")
trace(0x6043e26, "test al, al|je 0x60446f0")
trace(0x6043e4a,
      "mov rsi, rax|mov r13, rax|mov qword ptr [rbp - 0x200], rax|xor edx, edx|"
      "mov rax, qword ptr [rbp - 0x1c8]|mov rcx, qword ptr [rbp - 0x198]|neg r13|"
      "lea r12, [rsi - 1]|lea rcx, [rax + rcx - 1]|mov rdi, rax|add rcx, rsi|and rdi, r13|"
      "mov rax, rcx|mov qword ptr [rbp - 0x1b0], rdi|div rsi|sub rcx, rdx|xor edx, edx|"
      "mov r15, rcx|sub r15, rdi|lea rcx, [r12 + r15]|mov qword ptr [rbp - 0x1c0], r15|"
      "mov rax, rcx|div rsi|mov rax, rcx|sub rax, rdx|lea rdi, [rsi + rax]|"
      "mov qword ptr [rbp - 0x208], rax|call 0x63f0e30")
plt = next(md.disasm(read(0x63f0e30, 6), 0x63f0e30))
assert (plt.mnemonic, plt.op_str) == ("jmp", "qword ptr [rip + 0xfd532]")
got = plt.address + plt.size + plt.operands[0].mem.disp
rel, = (r for r in section(".rela.plt").iter_relocations() if r["r_offset"] == got)
assert rel["r_info_type"] == 7
assert section(".dynsym").get_symbol(rel["r_info_sym"]).name == "_Znam"
print(f"PLT 63f0e30 -> JUMP_SLOT {got:x} _Znam")

# Redirect to a valid, adjacent method. The digest check is already past.
struct.pack_into("<q", rela, positions[posix + 56] + 16, relative(posix + 64))
try:
    table(0x6022910, "N7rocksdb21PosixRandomAccessFileE", (0x6017060, 0x6017070))
except AssertionError:
    print("rejected +0x38 RELA addend changed to alignment getter")
else:
    raise AssertionError("corruption accepted")

with tempfile.TemporaryDirectory(dir="work") as tmp:
    exe = Path(tmp) / "plan"
    subprocess.run(["rustc", "+1.95.0", "--test", str(packet / "read_plan.rs"),
                    "-o", str(exe)], check=True)
    subprocess.run([exe, "--quiet"], check=True, capture_output=True)
    print("Rust read_plan dispatch_and_rounding passed")
