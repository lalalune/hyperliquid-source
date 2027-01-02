"""From repository root. Read the ELF as data only. Run independent Rust."""
import gzip
import hashlib
import struct
import subprocess
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")
packet = Path(__file__).resolve().parent
target = Path("artifacts/node/115/hl-node")
crate = Path("src/node115-nonce-text")
sha = lambda data: hashlib.sha256(data).hexdigest()
digest = sha(target.read_bytes())
if not (digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"):
    raise AssertionError()
print("node115", digest, "capstone", cs.__version__)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ops = {}
with target.open("rb") as f:
    elf = ELFFile(f)
    eh = elf.get_section_by_name(".eh_frame")
    text = elf.get_section_by_name(".text")
    frame = eh.data()
    for fde, start, end in [
        (0x1159700, 0x2923da0, 0x2923ee1),
        (0x10bf5ac, 0x1e29f50, 0x1e2a28d),
        (0xcec1b8, 0x1dbe700, 0x1dbe82f),
        (0xce9400, 0x1d77cf0, 0x1d77df0),
        (0x10aec4c, 0x1d75420, 0x1d75486),
        (0xfdf984, 0x5c56920, 0x5c569d8),
        (0xce907c, 0x1d75ea0, 0x1d761e2),
    ]:
        off = fde - eh["sh_addr"]
        length, back, delta, size = struct.unpack_from("<IIiI", frame, off)
        cie = off + 4 - back
        # Known zR and zPLR CIEs, R = pcrel | sdata4.
        if not (frame[cie+4:cie+17].hex() == "00000000017a5200017810011b" or (
            frame[cie+4:cie+19].hex() == "00000000017a504c5200017810079b"
            and frame[cie+24] == 0x1b)):
            raise AssertionError()
        if not (length >= 12 and fde+8+delta == start and start+size == end):
            raise AssertionError()
        f.seek(text["sh_offset"] + start - text["sh_addr"])
        ins = list(md.disasm(f.read(size), start))
        if not (sum(i.size for i in ins) == size):
            raise AssertionError()
        local = {i.address for i in ins}
        jumps = [i for i in ins if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM]
        if not (all(i.operands[0].imm in local for i in jumps)):
            raise AssertionError()
        print(f"FDE {fde:x} {start:x}..{end:x} bytes={size} ins={len(ins)} direct-jumps={len(jumps)}")
        ops.update((i.address, i) for i in ins)

# Selected edges, operand sources and stores, in ELF VA coordinates.
expected = """
2923daf call 0x1e29f50
1e2a00f mov byte ptr [rsp + 0x38], 1
1e2a081 call 0x1dbe700
1e2a08b je 0x1e2a0bd
1e2a099 call 0x1d772e0
1e2a0bd mov r15, qword ptr [rsp + 0x48]
1e2a0cf movabs rbp, 0x8000000000000000
1e2a0ec mov r12, rbp
1e2a127 mov r12, rbp
1e2a147 call 0x1d77cf0
1e2a14c cmp r12, rbp
1e2a14f je 0x1e2a17a
1e2a17d je 0x1e2a19a
1e2a185 call 0x1daeb80
1e2a19a mov rax, r15
1e2a19d jmp 0x1e2a1bc
1e2a1c2 call 0x2cf8390
1dbe725 movabs r8, 0x100002600
1dbe73c bt r8, r11
1dbe742 mov qword ptr [rdi + 0x28], rax
1dbe756 mov qword ptr [rsp + 8], 2
1dbe767 call 0x1d75420
1dbe77d cmp r11d, 0x5d
1dbe78d je 0x1dbe799
1dbe78f mov byte ptr [rsi + 8], 0
1dbe799 cmp r11b, 0x2c
1dbe79d jne 0x1dbe809
1dbe7a7 mov qword ptr [rdi + 0x28], rax
1dbe7ae jae 0x1dbe7e0
1dbe7c6 bt r8, rsi
1dbe7cc mov qword ptr [rdi + 0x28], rax
1dbe7e0 mov qword ptr [rsp + 8], 5
1dbe7ee jmp 0x1dbe767
1dbe7f3 cmp esi, 0x5d
1dbe7f6 je 0x1dbe817
1dbe809 mov qword ptr [rsp + 8], 7
1dbe812 jmp 0x1dbe75f
1dbe817 mov qword ptr [rsp + 8], 0x15
1dbe820 jmp 0x1dbe7e9
1d77cff jae 0x1d77d3e
1d77d3e mov qword ptr [rsp], 2
1d77d49 call 0x1d75420
1d77d9e cmp r9d, 0x5d
1d77da2 jne 0x1d77dce
1d77da9 mov qword ptr [rdi + 0x28], rax
1d77dad xor eax, eax
1d77dce mov qword ptr [rsp], 0x16
1d77dd9 call 0x1d75420
1d75427 mov rdx, qword ptr [rdi + 0x28]
1d75431 inc rdx
1d75438 mov rsi, qword ptr [rdi + 0x20]
1d7543c cmp rdx, rsi
1d7543f cmovae rdx, rsi
1d75446 call 0x5c56920
5c5692e cmp rdx, rsi
5c56936 lea rdx, [rdi + rbx]
1d75ec3 cmp eax, 0x2e
1d75ecc cmp eax, 0x45
1d75ed1 cmp eax, 0x65
"""
def matches(i, want):
    return i.mnemonic + " " + i.op_str == want


checks = {}
for line in expected.strip().splitlines():
    addr, want = line.split(" ", 1)
    i = ops[int(addr, 16)]
    got = i.mnemonic + " " + i.op_str
    print(addr, i.bytes.hex(), got)
    checks[i.address] = want
    if not (matches(i, want)):
        raise AssertionError((addr, got, want))

# Change the immediate in the actual decoded trailing-comma store.
def trailing_store(raw):
    i, = md.disasm(raw, 0x1dbe817)
    return matches(i, checks[i.address])

raw = bytes(ops[0x1dbe817].bytes)
bad = raw[:-4] + struct.pack("<I", 7)
if not (trailing_store(raw) and not trailing_store(bad)):
    raise AssertionError()
print("rejected trailing code mutation", bad.hex())

build = Path("work/foundation03")
args = ["--offline", "--locked", "--release", "-j2", "--manifest-path",
        str(crate / "Cargo.toml"), "--target-dir", str(build)]
print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
for path in [crate/"src/lib.rs", crate/"tests/sequence.rs", crate/"Cargo.lock"]:
    print(path, sha(path.read_bytes()))
subprocess.run(["cargo", "+1.95.0", "test", *args, "--", "--test-threads=1"], check=True)
subprocess.run(["cargo", "+1.95.0", "build", *args, "--bin", "nonce-text-client"], check=True)
prior = packet.parent / "RE-001-node115-nonce-text-rust"
data, want = [gzip.decompress((prior / (name+".tsv.gz")).read_bytes())
              for name in ("inputs", "expected")]
got = subprocess.check_output([build/"release/nonce-text-client"], input=data)
if not (got == want and len(got.splitlines()) == 71175):
    raise AssertionError()
print("legacy input", sha(data), "output", sha(got), "exact rows=71175")
