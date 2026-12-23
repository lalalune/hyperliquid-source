"""Static #115 dispatch comparison. Run from repository root with Python 3."""
import hashlib
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone
import elftools
from elftools.dwarf.callframe import CallFrameInfo
from elftools.dwarf.structs import DWARFStructs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")
packet = Path(__file__).resolve().parent
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
stream = open("artifacts/node/115/hl-node", "rb")
assert hashlib.file_digest(stream, "sha256").hexdigest() == digest
print("RE-012 #3911 node115", digest, "capstone", capstone.__version__, "pyelftools", elftools.__version__)
elf = ELFFile(stream)
eh = elf.get_dwarf_info().eh_frame_sec
frames = CallFrameInfo(eh.stream, eh.size, eh.address, DWARFStructs(True, 32, 8), for_eh_frame=True)


def read(va, size):
    stream.seek(next(elf.address_offsets(va, size)))
    data = stream.read(size)
    assert len(data) == size
    return data


def extent(start):
    with open("work/index/node-115-fde.tsv") as rows:
        row = next(line.split() for line in rows if line.startswith(f"{start:#x}\t"))
    fde = frames._parse_entry_at(int(row[4], 16) - eh.address)
    assert fde["initial_location"] == start
    end = start + fde["address_range"]
    assert end == int(row[1], 16)
    print(f"FDE {start:#x}..{end:#x}")
    return end


caller = 0x2b6aea0
end = extent(caller)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
ins = {i.address: i for i in md.disasm(read(caller, end - caller), caller)}
assert sum(i.size for i in ins.values()) == end - caller
for target in [0x2cd7d20, 0x2cd79c0]:
    extent(target)


def check(pc, mnemonic, operands=None):
    i = ins[pc]
    assert i.mnemonic == mnemonic and (operands is None or operands == i.op_str), hex(pc)
    print(f"{pc:x} {i.mnemonic} {i.op_str}".rstrip())
    return i


def pointer(pc, reg):
    i = check(pc, "lea")
    assert i.op_str.startswith(reg + ", [rip ")
    return pc + i.size + i.disp


check(0x2b6aec6, "call", "0x2cd7d20")
check(0x2b6aee8, "cmp", "al, 0x12")
check(0x2b6aeea, "jne", "0x2b6afc4")
check(0x2b6af16, "call", "0x2cd79c0")
check(0x2b6af21, "cmp", "r13b, 0x12")
check(0x2b6af25, "jne", "0x2b6b00d")
check(0x2b6af2b, "mov", "r8d, dword ptr [rsp + 0x44]")
maximum = check(0x2b6af30, "cmp", "r8, 6").operands[1].imm
check(0x2b6af34, "ja", "0x2b6b1f0")
base = pointer(0x2b6af3a, "rax")
check(0x2b6af41, "movsxd", "rcx, dword ptr [rax + r8*4]")
check(0x2b6af45, "add", "rcx, rax")
check(0x2b6af48, "jmp", "rcx")
name = pointer(0x2b6b1f0, "rbp")
length = check(0x2b6b1f7, "mov", "r15d, 3").operands[1].imm
label = read(name, length).decode("ascii")
descriptor = pointer(0x2b6b1fd, "rcx")
raw = read(descriptor, 16)
lo, hi = struct.unpack_from("<II", raw, 8)
assert (label, lo, hi) == ("Msg", 0, maximum)
print(f"{name:#x} {label} {descriptor:#x} {raw.hex()}")
check(0x2b6b204, "mov", "r13b, 5")
check(0x2b6b207, "jmp", "0x2b6b030")
check(0x2b6b030, "shl", "r8, 0x20")
check(0x2b6b034, "shl", "edi, 8")
check(0x2b6b037, "or", "rdi, r8")
check(0x2b6b03a, "movzx", "eax, r13b")
check(0x2b6b03e, "or", "rax, rdi")
check(0x2b6b041, "mov", "qword ptr [rbx + 8], rax")
check(0x2b6b045, "mov", "qword ptr [rbx + 0x10], rbp")
check(0x2b6b049, "mov", "qword ptr [rbx + 0x18], r15")
check(0x2b6b04d, "mov", "qword ptr [rbx + 0x20], rcx")
check(0x2b6b051, "add", "r12, 6")
check(0x2b6b055, "mov", "qword ptr [rbx], r12")
check(0x2b6b06c, "ret")

table = read(base, 4 * (maximum + 1))
print(f"table {base:#x} {table.hex()}")


def routes(data):
    for (delta,) in struct.iter_unpack("<i", data):
        entry = base + delta
        pc = entry
        while ins[pc].mnemonic in ("lea", "mov"):
            pc += ins[pc].size
        call = ins[pc]
        assert call.mnemonic == "call" and call.operands[0].type == capstone.CS_OP_IMM
        yield entry, pc, call.operands[0].imm


for kind, (entry, pc, target) in enumerate(routes(table)):
    print(f"{kind} entry {entry:#x} call {pc:#x} -> {target:#x}")
    extent(target)

with tempfile.TemporaryDirectory(dir="work") as tmp:
    build = Path(tmp)
    debug = build / "debug"
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "-j2",
                    "--manifest-path", "src/node115-listener-prefix/Cargo.toml",
                    "--target-dir", tmp], check=True)
    subprocess.run(["rustc", "+1.95.0", "--edition=2024", packet / "probe.rs",
                    "--extern", f"node115_listener_prefix={debug}/libnode115_listener_prefix.rlib",
                    "-L", f"dependency={debug}/deps", "-o", build / "probe"], check=True)
    outputs = subprocess.check_output([build / "probe"], text=True).splitlines()
assert [int(row.split()[0]) for row in outputs] == [*range(8), 250, 256, 2**32 - 1]


def compare(data):
    calls = list(routes(data))
    for row in outputs:
        kind = int(row.split()[0])
        result = f"{calls[kind][2]:#x}" if kind <= maximum else f"{label} {lo} {hi} {kind}"
        if row != f"{kind} {result}":
            raise ValueError(f"Rust {row}, ELF {kind} {result}")


compare(table)
print("Rust compared", *outputs, sep="\n")
try:
    compare(table[:24] + table[20:24])
except ValueError as error:
    print("REJECT slot 6 redirected to slot 5:", error)
else:
    raise AssertionError("corrupt table accepted")
