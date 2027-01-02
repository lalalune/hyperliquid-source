"""Static #115 evidence and offline comparison with the assigned Rust package."""
from hashlib import sha256
from pathlib import Path
from struct import unpack
from subprocess import check_output
from tempfile import TemporaryDirectory

import capstone
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")

packet = Path(__file__).resolve().parent
crate = Path("src/node115-asset-metadata-encoder")
target = Path("artifacts/node/115/hl-node")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-005 #3907 Linux AMD64 #115", digest)
print("capstone", capstone.__version__, "pyelftools", elftools.__version__)
stream = target.open("rb")
assert sha256(stream.read()).hexdigest() == digest
elf = ELFFile(stream)
assert elf["e_machine"] == "EM_X86_64"
sections = [elf.get_section_by_name(s) for s in (".text", ".rodata", ".eh_frame")]


def read(va, size):
    if isinstance(size, bool) or size <= 0:
        raise ValueError("read size must be positive")
    for section in sections:
        offset = va - section["sh_addr"]
        if 0 <= offset <= section["sh_size"] - size:
            stream.seek(section["sh_offset"] + offset)
            return stream.read(size)
    raise ValueError(hex(va))


md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
code = {}
for fde, start, end in [
    (0xda5eb8, 0x2f18910, 0x2f18a5d),
    (0xda1690, 0x2ec9bd0, 0x2ec9e58),
    (0xda5e68, 0x2f186b0, 0x2f1890c),
    (0xda0ecc, 0x2ec6470, 0x2ec66a9),
    (0xd9f654, 0x2ebb830, 0x2ebb9b3),
    (0xda3110, 0x2ee1ee0, 0x2ee2092),
]:
    length, back, delta, size = unpack("<IIiI", read(fde, 16))
    assert length >= 12 and fde + 4 - back == 0xca6ed8
    assert read(0xca6ed8, 17) == bytes.fromhex("1400000000000000017a5200017810011b")
    assert (fde + 8 + delta, size) == (start, end - start)
    body = read(start, size)
    ins = {i.address: i for i in md.disasm(body, start)}
    assert sum(i.size for i in ins.values()) == size
    jumps = [i for i in ins.values() if i.group(capstone.CS_GRP_JUMP)]
    assert all(i.operands[0].type == capstone.CS_OP_IMM and
               i.operands[0].imm in ins for i in jumps)
    print(f"FDE {fde:x} [{start:x},{end:x}) {size}B {len(ins)} insns "
          f"{len(jumps)} local jumps", sha256(body).hexdigest())
    code.update(ins)


def check(addr, expected, replacement=None):
    ins = code[addr]
    if replacement is not None:
        ins = next(md.disasm(replacement, addr))
    actual = ins.mnemonic + " " + ins.op_str
    assert actual == expected, (hex(addr), actual, expected)
    print(f"{addr:x} {ins.bytes.hex():20} {actual}")
    return ins


def literal(site, va, n):
    ins = code[site]
    assert ins.mnemonic == "lea" and ins.operands[1].mem.base == capstone.x86.X86_REG_RIP
    assert site + ins.size + ins.disp == va
    check(site, "lea " + ins.op_str)
    return read(va, n)


keys = [literal(0x2f1894c, 0x459be0, 8), literal(0x2f18983, 0x6445e1, 12),
        literal(0x2f189a6, 0x6445ed, 15)]
assert keys == [b"universe", b"marginTables", b"collateralToken"]
print("keys", keys)
for line in """
2f1891e mov r15, qword ptr [rdi + 0x30]
2f18936 mov byte ptr [rcx + rax], 0x7b
2f18941 mov word ptr [rsp], 0x100
2f18956 mov edx, 8
2f1895b mov rcx, rbx
2f1895e call 0x2ec9bd0
2f18966 je 0x2f18974
2f18974 test r15, r15
2f18977 je 0x2f1899c
2f1897f lea rcx, [rbx + 0x18]
2f1898d mov edx, 0xc
2f18992 call 0x2ec6470
2ec6548 mov rdx, qword ptr [r14 + 0x18]
2ec654c test rdx, rdx
2f189a2 add rbx, 0x38
2f189b0 mov edx, 0xf
2f189b5 mov rcx, rbx
2f189b8 call 0x2ebb830
2f189e6 mov byte ptr [rax + rsi], 0x7d
2ec9beb cmp byte ptr [rdi + 1], 1
2ec9bef je 0x2ec9c10
2ec9c10 mov byte ptr [rdi + 1], 2
2ec9c36 call 0x2ecabd0
2ec9c57 mov r14, qword ptr [r15 + 8]
2ec9c5b mov r12, qword ptr [r15 + 0x10]
2ec9c73 mov byte ptr [rax + rsi], 0x3a
2ec9c92 mov byte ptr [rax + rsi], 0x5b
2ec9c9d test r12, r12
2ec9ca0 je 0x2ec9d2c
2ec9cac call 0x2f186b0
2ec9cb4 jne 0x2ec9d46
2ec9cba shl r12, 6
2ec9cbe add r14, 0x40
2ec9cc2 add r12, -0x40
2ec9cd6 je 0x2ec9d28
2ec9ce5 mov byte ptr [rax + rsi], 0x2c
2ec9cf6 call 0x2f186b0
2ec9cfb add r14, 0x40
2ec9cff add r12, -0x40
2ec9d06 je 0x2ec9cd0
2ec9d08 jmp 0x2ec9d46
2ec9d39 mov byte ptr [rax + rsi], 0x5d
2ebb844 mov rbx, rcx
2ebb865 mov byte ptr [rcx + rax], 0x2c
2ebb896 call 0x2ecabd0
2ebb8cb mov byte ptr [rax + rsi], 0x3a
2ebb8d9 mov rsi, qword ptr [rbx]
2ebb8dc call 0x2ee1ee0
2ee1eee mov r12d, 0x14
2ee1ef4 cmp rsi, 0x2710
2ee1efb jb 0x2ee1fb3
2ee1f06 movabs rdi, 0x346dc5d63886594b
2ee1f23 mul rdi
2ee1f33 shr rdx, 0xb
2ee1f37 imul r9, rdx, 0x2710
2ee1f41 sub rax, r9
2ee1f47 shr r9d, 2
2ee1f4f imul r10d, r9d, 0x147b
2ee1f56 shr r10d, 0x11
2ee1f89 cmp rsi, 0x5f5e0ff
2ee1f93 ja 0x2ee1f20
2ee1faa or dl, 0x30
2ee1fb6 cmp rdx, 0x63
2ee1fce imul eax, eax, 0x147b
2ee1ff2 cmp rdx, 0xa
2ee2049 mov qword ptr [rbx + 0x10], r15
""".strip().splitlines():
    site, expected = line.split(" ", 1)
    check(int(site, 16), expected)

# Re-decode damaged copies after authentication, independently of the digest gate.
for addr, index, mask in [(0x2ec9cfb, 3, 0x20), (0x2ebb8d9, 0, 8),
                          (0x2f18977, 0, 1)]:
    original = code[addr]
    damaged = bytearray(original.bytes)
    damaged[index] ^= mask
    try:
        check(addr, original.mnemonic + " " + original.op_str, damaged)
    except AssertionError as error:
        print("rejected", damaged.hex(), error)
    else:
        raise AssertionError("accepted mutation")

pairs = literal(0x2ee1f10, 0x642459, 200)
assert pairs == literal(0x2ee1fdf, 0x642459, 200) == literal(0x2ee1ffe, 0x642459, 200)
assert pairs == b"".join(b"%02d" % i for i in range(100))
magic = code[0x2ee1f06].operands[1].imm
shift = 64 + code[0x2ee1f33].operands[1].imm
radix = code[0x2ee1ef4].operands[1].imm
# Reciprocal excess times any u64 is below one numerator unit after scaling.
excess = magic * radix - (1 << shift)
assert 0 <= excess and excess * (2**64 - 1) < (1 << shift)


def split(n):
    q = ((n >> 2) * code[0x2ee1f4f].operands[2].imm) >> 17
    return q, n - 100 * q


assert all(split(n) == divmod(n, 100) for n in range(radix))


def pair(n):
    assert 0 <= n < 100
    return pairs[n * 2:n * 2 + 2]


def decimal(n):
    tail = b""
    while n >= radix:
        q = (n * magic) >> shift
        hi, lo = split(n - q * radix)
        tail = pair(hi) + pair(lo) + tail
        n = q
    if n >= 100:
        n, lo = split(n)
        tail = pair(lo) + tail
    return (bytes([n | 48]) if n < 10 else pair(n)) + tail


frozen = packet.parent / "RE-005-asset-metadata-encoder-115/frozen-cases.tsv"
records = [bytes.fromhex(line.split("\t")[-1]) for line in frozen.read_text().splitlines()[1:3]]
records.append(records[0])
tokens = set(range(10001)) | {2**64 - 1}
for fence in [10**i for i in range(5, 20)] + [2**32, 2**63]:
    tokens.update((fence - 1, fence, fence + 1))
cases = [(n, v) for v in sorted(tokens) for n in range(4)]
inputs = b"".join(b"%d %d\n" % case for case in cases)
print("pair table", sha256(pairs).hexdigest(), "reciprocal excess", excess)
print(check_output(["rustc", "+1.95.0", "-V"]).decode().strip())
with TemporaryDirectory(dir="work") as tmp:
    out = Path(tmp)
    check_output(["cargo", "+1.95.0", "build", "--offline", "--locked", "-j2",
                  "--manifest-path", crate / "Cargo.toml", "--target-dir", out])
    lib = out / "debug/libnode115_asset_metadata_encoder.rlib"
    check_output(["rustc", "+1.95.0", "--edition=2024", packet / "probe.rs",
                  "--extern", f"node115_asset_metadata_encoder={lib}",
                  "-L", f"dependency={out}/debug/deps", "-o", out / "probe"])
    raw = check_output([out / "probe"], input=inputs)
lines = raw.split(b"\n")
assert len(lines) == len(cases) + 1 and not lines[-1]
for (count, value), actual in zip(cases, lines):
    expected = (b'{"' + keys[0] + b'":[' + b",".join(records[:count]) +
                b'],"' + keys[2] + b'":' + decimal(value) + b'}')
    assert actual == expected, (count, value, actual, expected)
print("Rust output first/last", lines[0], lines[-2])
print(len(tokens), "tokens x 4 lengths =", len(cases), "matches, 0 differences",
      sha256(raw).hexdigest())
