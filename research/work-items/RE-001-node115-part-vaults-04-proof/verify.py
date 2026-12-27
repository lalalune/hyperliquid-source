"""Run from repository root. Only the independently compiled probe is executed."""
import hashlib
import math
from pathlib import Path
import struct
import subprocess as sp
import sys
import tempfile

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

EXPECTED_OFFLINE_TXT_EXACT = ['RE-001 #3925 part-vaults-04 Linux AMD64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', '3.12.3 capstone 5.0.7 pyelftools 0.32', 'GNU readelf (GNU Binutils for Ubuntu) 2.42', 'rustc 1.95.0 (59807616e 2026-04-14)', '005ff59c 0000000000000050 00268e74 FDE cie=0039672c pc=00000000044ad9e0..00000000044ae31f', '005ff644 0000000000000050 00268f1c FDE cie=0039672c pc=00000000044ae810..00000000044af2e1', '44aee4c e88febffff           call 0x44ad9e0', 'callee bytes 2367 instructions 543 internal jumps 75', '44ade57 4c8b8424b0000000     mov r8, qword ptr [rsp + 0xb0]', '44ade5f 488b9424b8000000     mov rdx, qword ptr [rsp + 0xb8]', '44ade67 488b8c24c0000000     mov rcx, qword ptr [rsp + 0xc0]', '44ade6f 488bb424c8000000     mov rsi, qword ptr [rsp + 0xc8]', '44ade77 4d39e0               cmp r8, r12', '44ade7a 7517                 jne 0x44ade93', '44ade93 b802000000           mov eax, 2', '44ade98 4d8d4f50             lea r9, [r15 + 0x50]', '44ade9c 4c894c2408           mov qword ptr [rsp + 8], r9', '44adea1 4889442410           mov qword ptr [rsp + 0x10], rax', '44adea6 4c89442418           mov qword ptr [rsp + 0x18], r8', '44adeab 4889542420           mov qword ptr [rsp + 0x20], rdx', '44adeb0 48894c2428           mov qword ptr [rsp + 0x28], rcx', '44adeb5 4889742430           mov qword ptr [rsp + 0x30], rsi', '44adf04 4c8dac24d0000000     lea r13, [rsp + 0xd0]', '44adf0c 488dac24f0000000     lea rbp, [rsp + 0xf0]', '44adf14 4883f802             cmp rax, 2', '44adf18 7456                 je 0x44adf70', '44adf70 488b442430           mov rax, qword ptr [rsp + 0x30]', '44adf75 4885c0               test rax, rax', '44adf78 0f8443010000         je 0x44ae0c1', '44adf7e 488b4c2428           mov rcx, qword ptr [rsp + 0x28]', '44adf83 488d5101             lea rdx, [rcx + 1]', '44adf87 488b742418           mov rsi, qword ptr [rsp + 0x18]', '44adf8c 4839f2               cmp rdx, rsi', '44adf8f ba00000000           mov edx, 0', '44adf94 480f42f2             cmovb rsi, rdx', '44adf98 488b542420           mov rdx, qword ptr [rsp + 0x20]', '44adf9d 48f7de               neg rsi', '44adfa0 4801ce               add rsi, rcx', '44adfa3 48ffc6               inc rsi', '44adfa6 4889742428           mov qword ptr [rsp + 0x28], rsi', '44adfab 48ffc8               dec rax', '44adfae 4889442430           mov qword ptr [rsp + 0x30], rax', '44adfb3 48c1e105             shl rcx, 5', '44adfb7 488b440a10           mov rax, qword ptr [rdx + rcx + 0x10]', '44adfbc 4889842490000000     mov qword ptr [rsp + 0x90], rax', '44adfc4 0f10040a             movups xmm0, xmmword ptr [rdx + rcx]', '44adfc8 0f29842480000000     movaps xmmword ptr [rsp + 0x80], xmm0', '44adfd0 f20f10440a18         movsd xmm0, qword ptr [rdx + rcx + 0x18]', '44adfd6 8b842490000000       mov eax, dword ptr [rsp + 0x90]', '44adfdd 898424e0000000       mov dword ptr [rsp + 0xe0], eax', '44adfe4 0f288c2480000000     movaps xmm1, xmmword ptr [rsp + 0x80]', '44adfec 0f298c24d0000000     movaps xmmword ptr [rsp + 0xd0], xmm1', '44adff4 0f57c9               xorps xmm1, xmm1', '44adff7 f20f114c2478         movsd qword ptr [rsp + 0x78], xmm1', '44adffd f20f100d1bb9fafb     movsd xmm1, qword ptr [rip - 0x40546e5]', '44ae005 660f2ec8             ucomisd xmm1, xmm0', '44ae009 7740                 ja 0x44ae04b', '44ae00b 66480f7ec0           movq rax, xmm0', '44ae010 48b9ffffffffffffff7f movabs rcx, 0x7fffffffffffffff', '44ae01a 4821c8               and rax, rcx', '44ae01d 48b9ffffffffffffef7f movabs rcx, 0x7fefffffffffffff', '44ae027 4839c8               cmp rax, rcx', '44ae02a 0f9fc0               setg al', '44ae02d 08d8                 or al, bl', '44ae02f 751a                 jne 0x44ae04b', '44ae031 f20f5e442470         divsd xmm0, qword ptr [rsp + 0x70]', '44ae037 660f2e05d1affafb     ucomisd xmm0, qword ptr [rip - 0x405502f]', '44ae03f 7504                 jne 0x44ae045', '44ae041 660f57c0             xorpd xmm0, xmm0', '44ae045 f20f11442478         movsd qword ptr [rsp + 0x78], xmm0', '44ae04b 4c89e7               mov rdi, r12', '44ae04e 488b742408           mov rsi, qword ptr [rsp + 8]', '44ae053 4c89ea               mov rdx, r13', '44ae056 e8f55482ff           call 0x3cd3550', '44ae097 e884bba6ff           call 0x3f19c20', '44ae09c f20f10442478         movsd xmm0, qword ptr [rsp + 0x78]', '44ae0a2 f20f1100             movsd qword ptr [rax], xmm0', '44ae0a6 488b442410           mov rax, qword ptr [rsp + 0x10]', '44ae0ab 4883f802             cmp rax, 2', '44ae0af 0f856bfeffff         jne 0x44adf20', '44ae0b5 e9b6feffff           jmp 0x44adf70', 'rejected 0x44adf96 0x46', 'rejected 0x44adfb6 0x4', 'rejected 0x44adfd5 0x14', 'cases 1655 crossing end 600 ordered writes 5775', 'Rust and static reference agree 5821fbed568627cdfa43081e72f7c3c8c1785d32d391d9c4ff479d2a7eaaff14']

def offline_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_TXT_EXACT else 'offline.txt'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_txt_exact_mismatch(open(_exact_dir / 'offline.txt').read().splitlines()):
    raise AssertionError('offline.txt exact mismatch')


if not __debug__:
    raise RuntimeError("assertions required")

packet = Path(__file__).resolve().parent
target = Path("artifacts/node/115/hl-node")
crate = Path("src/node115-vault-redistribution")
digest = hashlib.sha256(target.read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-001 #3925 part-vaults-04 Linux AMD64 #115", digest)
print(sys.version.split()[0], "capstone", cs.__version__, "pyelftools", elftools.__version__)
for cmd in (["readelf", "--version"], ["rustc", "+1.95.0", "-V"]):
    print(sp.check_output(cmd, text=True).splitlines()[0])

ranges = [(0x44ad9e0, 0x44ae31f), (0x44ae810, 0x44af2e1)]
with sp.Popen(["readelf", "-wf", target], stdout=sp.PIPE, text=True) as proc:
    found = [line.strip() for line in proc.stdout if " FDE " in line and
             any(f"pc={a:016x}..{b:016x}" in line for a, b in ranges)]
    assert proc.wait() == 0
assert len(found) == 2
print(*found, sep="\n")

md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
with target.open("rb") as f:
    elf = ELFFile(f)

    def read(va, size):
        f.seek(next(elf.address_offsets(va, size)))
        return f.read(size)

    scale, threshold, floor = [struct.unpack("<d", read(a, 8))[0]
                               for a in (0x4599a0, 0x459920, 0x459ba0)]
    assert (scale, threshold, floor) == (1e6, 1e-7, 1e-15)
    bodies = [read(a, b-a) for a, b in ranges]


def decode(raw, bounds):
    start, end = bounds
    ins = {i.address: i for i in md.disasm(raw, start)}
    last = ins[max(ins)]
    assert last.address + last.size == end
    return ins


def show(i):
    print(f"{i.address:x} {i.bytes.hex():20} {i.mnemonic} {i.op_str}")


caller = decode(bodies[1], ranges[1])
xref = caller[0x44aee4c]
assert (xref.mnemonic, xref.op_str) == ("call", "0x44ad9e0")
show(xref)
body = decode(bodies[0], ranges[0])
edges = 0
for i in body.values():
    if i.group(cs.CS_GRP_JUMP):
        assert i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in body
        edges += 1
print("callee bytes", len(bodies[0]), "instructions", len(body), "internal jumps", edges)

# Exact decoded dataflow from flat dispatch to the common numerator guard.
def check_walk(ins):
    actual = [i.mnemonic + " " + i.op_str for a, i in ins.items()
              if 0x44adf70 <= a < 0x44adff4]
    expected = """mov rax, qword ptr [rsp + 0x30]
test rax, rax
je 0x44ae0c1
mov rcx, qword ptr [rsp + 0x28]
lea rdx, [rcx + 1]
mov rsi, qword ptr [rsp + 0x18]
cmp rdx, rsi
mov edx, 0
cmovb rsi, rdx
mov rdx, qword ptr [rsp + 0x20]
neg rsi
add rsi, rcx
inc rsi
mov qword ptr [rsp + 0x28], rsi
dec rax
mov qword ptr [rsp + 0x30], rax
shl rcx, 5
mov rax, qword ptr [rdx + rcx + 0x10]
mov qword ptr [rsp + 0x90], rax
movups xmm0, xmmword ptr [rdx + rcx]
movaps xmmword ptr [rsp + 0x80], xmm0
movsd xmm0, qword ptr [rdx + rcx + 0x18]
mov eax, dword ptr [rsp + 0x90]
mov dword ptr [rsp + 0xe0], eax
movaps xmm1, xmmword ptr [rsp + 0x80]
movaps xmmword ptr [rsp + 0xd0], xmm1""".splitlines()
    assert actual == expected, "walk mismatch"


check_walk(body)
for a, op in {
    0x44ade7a: "jne 0x44ade93", 0x44ade93: "mov eax, 2",
    0x44adf14: "cmp rax, 2", 0x44adf18: "je 0x44adf70",
    0x44ae009: "ja 0x44ae04b", 0x44ae02f: "jne 0x44ae04b",
    0x44ae053: "mov rdx, r13", 0x44ae056: "call 0x3cd3550",
    0x44ae097: "call 0x3f19c20", 0x44ae0a2: "movsd qword ptr [rax], xmm0",
    0x44ae0ab: "cmp rax, 2", 0x44ae0af: "jne 0x44adf20",
    0x44ae0b5: "jmp 0x44adf70",
}.items():
    assert body[a].mnemonic + " " + body[a].op_str == op
for a, i in body.items():
    if (0x44ade57 <= a <= 0x44ade7a or 0x44ade93 <= a <= 0x44adeb5 or
        0x44adf04 <= a <= 0x44adf18 or 0x44adf70 <= a <= 0x44ae056 or
            0x44ae097 <= a <= 0x44ae0b5):
        show(i)

for addr, replacement in [(0x44adf96, 0x46), (0x44adfb6, 4), (0x44adfd5, 20)]:
    damaged = bytearray(bodies[0])
    damaged[addr-ranges[0][0]] = replacement
    mutated = decode(bytes(damaged), ranges[0])
    try:
        check_walk(mutated)
    except AssertionError as error:
        assert str(error) == "walk mismatch"
        print("rejected", hex(addr), hex(replacement))
    else:
        raise AssertionError("accepted damaged walk")

# Independent indexed reference using the checked instruction operands.
stride = 1 << body[0x44adfb3].operands[1].imm
offset = body[0x44adfd0].operands[1].mem.disp
width = body[0x44adfc4].operands[1].size + body[0x44adfd6].operands[1].size
nums = [threshold, math.nextafter(threshold, 0), -1., 3.25, math.inf,
        math.nan, sys.float_info.max, 0., math.nextafter(threshold, math.inf)]
inputs = bytearray()
expected = bytearray()
cases = wraps = 0
for cap in range(10):
    rows = b"".join(bytes((j*17+i) % 256 for j in range(20)) + b"PAD!" +
                    struct.pack("<d", nums[i]) for i in range(cap))
    for head in range(max(1, cap)):
        for count in range(cap+1):
            for prior, delta in [(3000000, -1000000), (-1, 2), (7, -7),
                                 (2**63-1, 1), (-2**63, -1)]:
                inputs.extend(struct.pack("<BBBqq", cap, head, count, prior, delta) + rows)
                cases += 1
                wraps += head + count > cap
                d = min(2**63-1, max(0, prior + delta)) / scale
                cursor = head
                for _ in range(count):
                    base = cursor * stride
                    cursor += 1
                    if cursor >= cap:
                        cursor -= cap
                    n, = struct.unpack_from("<d", rows, base + offset)
                    q = 0.0
                    if n >= threshold and math.isfinite(n) and d >= floor:
                        q = n / d
                    expected.extend(rows[base:base+width])
                    expected.extend(struct.pack("<d", q if math.isfinite(q) else 0.0))

Path("work").mkdir(exist_ok=True)
with tempfile.TemporaryDirectory(dir="work") as tmp:
    lib = Path(tmp) / "libvault_flat.rlib"
    exe = Path(tmp) / "probe"
    rust = ["rustc", "+1.95.0", "--edition=2021", "-O"]
    sp.run(rust + ["--crate-name", "vault_flat", "--crate-type=rlib",
                   crate / "flat.rs", "-o", lib], check=True)
    sp.run(rust + [packet / "probe.rs", "--extern", f"vault_flat={lib}",
                   "-o", exe], check=True)
    actual = sp.check_output([exe], input=inputs)
assert len(actual) == len(expected)
for pos in range(0, len(actual), 28):
    assert actual[pos:pos+28] == expected[pos:pos+28], pos
print("cases", cases, "crossing end", wraps, "ordered writes", len(actual)//28)
print("Rust and static reference agree", hashlib.sha256(actual).hexdigest())
