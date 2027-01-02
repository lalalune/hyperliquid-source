"""Static Linux #115 checks and differential against the offline Rust writer."""
import hashlib
import io
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

packet = Path(__file__).resolve().parent
root = packet.parents[2]
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
data = (root / "artifacts/node/115/hl-node").read_bytes()
if not __debug__ or hashlib.sha256(data).hexdigest() != digest:
    raise SystemExit("require assertions and authenticated node #115")
print("RE-005 #3907 Linux x86-64 #115", digest)
print("capstone", capstone.__version__, "pyelftools", elftools.__version__)
elf = ELFFile(io.BytesIO(data))
assert elf["e_machine"] == "EM_X86_64" and elf.little_endian


def read(section, va, n):
    s = elf.get_section_by_name(section)
    pos = va - s["sh_addr"]
    assert 0 <= pos <= s["sh_size"] - n
    off = s["sh_offset"] + pos
    return data[off:off+n]


md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
ins = {}
cie = 0xca6ed8
# zR, PC-relative signed four-byte initial location
assert read(".eh_frame", cie+8, 9) == b"\x01zR\0\x01\x78\x10\x01\x1b"
for fde, start, end in [(0xf9c0d0, 0x581f160, 0x581f797),
                        (0xf9c7a4, 0x5822910, 0x5822b90),
                        (0xfbb4b0, 0x5963a10, 0x5963a9e)]:
    back, rel, size = struct.unpack("<IiI", read(".eh_frame", fde+4, 12))
    assert fde+4-back == cie and fde+8+rel == start and start+size == end
    code = read(".text", start, size)
    decoded = list(md.disasm(code, start))
    assert sum(i.size for i in decoded) == size
    ins.update((i.address, i) for i in decoded)
    print(f"FDE {fde:x} [{start:x},{end:x})", hashlib.sha256(code).hexdigest())


def check(addr, expected):
    i = ins[addr]
    actual = (i.mnemonic + " " + i.op_str).strip()
    print(f"{addr:x}", actual)
    assert actual == expected, expected
    return i


def rip(addr):
    i = ins[addr]
    return addr + i.size + i.disp


check(0x581f17a, "lea rbp, [rsi + 0x178]")
check(0x581f190, "cmp rax, 0x13")
check(0x581f194, "jbe 0x581f667")
check(0x581f1a8, "mov ecx, dword ptr [rbp + 0x10]")
check(0x581f1ab, "mov dword ptr [rax + rsi + 0x10], ecx")
check(0x581f1af, "movups xmm0, xmmword ptr [rbp]")
check(0x581f1b3, "movups xmmword ptr [rax + rsi], xmm0")
check(0x581f1b7, "add rsi, 0x14")
check(0x581f19a, "movabs r13, 0x8000000000000000")
check(0x581f1bb, "mov rax, qword ptr [r15]")
check(0x581f1be, "mov rcx, rax")
check(0x581f1c1, "xor rcx, r13")
check(0x581f1c4, "test rax, rax")
check(0x581f1c7, "mov eax, 2")
check(0x581f1cc, "cmovs rax, rcx")
check(0x581f1d0, "mov qword ptr [r14 + 0x20], rsi")
table = rip(0x581f1d4)
assert table == 0x935b40
entry = table + int.from_bytes(read(".rodata", table, 4), "little", signed=True)
assert entry == 0x581f1e4
print(f"table {table:x}[0] -> {entry:x}")
check(0x581f1db, "movsxd rax, dword ptr [rcx + rax*4]")
check(0x581f1df, "add rax, rcx")
check(0x581f1e2, "jmp rax")
check(0x581f1e8, "je 0x581f6eb")
tag = check(0x581f1f2, "mov byte ptr [rax + rsi], 0").operands[1].imm
check(0x581f1f6, "inc rsi")
check(0x581f1f9, "mov qword ptr [r14 + 0x20], rsi")
check(0x581f1fd, "mov r13, qword ptr [r15 + 8]")
check(0x581f201, "mov r15, qword ptr [r13 + 0x20]")
check(0x581f20d, "mov rdx, r15")
check(0x581f210, "call 0x5822910")
check(0x581f21a, "cmp rax, 8")
check(0x581f21e, "jne 0x581f62b")
check(0x581f224, "mov rsi, qword ptr [r13 + 0x18]")
check(0x581f233, "cmp r15, rax")
check(0x581f236, "ja 0x581f76f")
check(0x581f23c, "test r15, r15")
check(0x581f23f, "je 0x581f251")
check(0x581f248, "mov rdx, r15")
check(0x581f24b, "call qword ptr [rip + 0xcc02b7]")
relocs = elf.get_section_by_name(".rela.dyn")
symbols = elf.get_section(relocs["sh_link"])
slot = rip(0x581f24b)
r = next(r for r in relocs.iter_relocations() if r["r_offset"] == slot)
assert r["r_info_type"] == 6 and symbols.get_symbol(r["r_info_sym"]).name == "memcpy"
print(f"{slot:x} GLOB_DAT memcpy")
check(0x581f251, "add r13, r15")
check(0x581f254, "mov qword ptr [r14 + 0x20], r13")
for arg, value, call, jump, resume in [
    (0x581f667, "edx, 0x14", 0x581f67a, 0x581f683, 0x581f19a),
    (0x581f6eb, "edx, 1", 0x581f6fe, 0x581f707, 0x581f1ee),
    (0x581f783, "rdx, r15", 0x581f786, 0x581f792, 0x581f241),
]:
    check(arg, "mov " + value)
    check(call, "call 0x5963a10")
    check(jump, f"jmp {resume:#x}")
check(0x5963a27, "add rdx, rsi")
check(0x5963a83, "mov qword ptr [r14], rbx")

small = check(0x5822915, "cmp rdx, 0xfb").operands[1].imm
check(0x582291c, "jae 0x582293a")
check(0x582292f, "mov byte ptr [rcx + rax], dl")
medium = check(0x582293a, "cmp rdx, 0x10000").operands[1].imm
check(0x5822941, "jae 0x582297b")
check(0x582297b, "mov rax, rdx")
shift = check(0x582297e, "shr rax, 0x20").operands[1].imm
check(0x5822982, "jne 0x58229bb")
forms = []
for prefix, marker, store, operand in [
    (0x5822957, 0xfb, 0x5822970, "word ptr [r8 + rax], dx"),
    (0x5822998, 0xfc, 0x58229b1, "dword ptr [r8 + rax], edx"),
    (0x58229cf, 0xfd, 0x58229e8, "qword ptr [r8 + rax], rdx"),
]:
    m = check(prefix, f"mov byte ptr [r8 + rax], {marker:#x}")
    w = check(store, "mov " + operand)
    forms.append((m.operands[1].imm, w.operands[0].size))
check(0x58229f4, "mov qword ptr [rdi], 8")


def length(n):
    if isinstance(n, bool) or not 0 <= n <= 0xffffffffffffffff:
        raise ValueError("length out of u64 range: %r" % (n,))
    if n < small:
        return bytes([n])
    marker, width = forms[0 if n < medium else 2 if n >> shift else 1]
    return bytes([marker]) + n.to_bytes(width, "little")


def run(*args):
    return subprocess.check_output(args, cwd=root)


crate = "src/node115-replay-forward-frame/Cargo.toml"
print(run("rustc", "+1.95.0", "-V").decode().strip())
(root / "work").mkdir(exist_ok=True)
with tempfile.TemporaryDirectory(dir=root / "work") as tmp:
    flags = ["--offline", "--locked", "-j2", "--manifest-path", crate, "--target-dir", tmp]
    run("cargo", "+1.95.0", "build", "--lib", *flags)
    probe = Path(tmp) / "probe"
    run("rustc", "+1.95.0", "--edition=2024", packet / "probe.rs",
        "-L", f"dependency={tmp}/debug/deps", "--extern",
        f"node115_replay_forward_frame={tmp}/debug/libnode115_replay_forward_frame.rlib",
        "-o", probe)
    lengths = [0, 1, small-1, small, medium-1, medium, 0x10203]
    actual = run(probe, *map(str, lengths))
    for n in lengths:
        expected = (b"\xee0123456789abcdefghij" + bytes([tag]) + length(n)
                    + bytes(i & 255 for i in range(n)))
        assert actual[:len(expected)] == expected
        actual = actual[len(expected):]
        print("match", n, length(n).hex(), len(expected), hashlib.sha256(expected).hexdigest())
    assert not actual
    tests = run("cargo", "+1.95.0", "test", *flags, "--", "--test-threads=1").decode()
    assert "test mutated_length_exceeds_actual_span ... ok" in tests
    print(tests.strip())
