"""Static #115 checks and an offline comparison with independent Rust."""
import hashlib
import itertools
from pathlib import Path
import subprocess
import sys
import tempfile

import capstone as cs

sys.path.insert(0, "tools")
from elf_index import unwind_index
from fde_extents import eh_frame_records

if not __debug__:
    raise SystemExit("run without -O")
target = Path("artifacts/node/115/hl-node")
data = target.read_bytes()
digest = hashlib.sha256(data).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-010 #3924", digest, sys.version.split()[0], "capstone", cs.__version__)
secs, index = unwind_index(data)
_, frames = eh_frame_records(data, secs)
text = next(s for s in secs if s["name"] == ".text")
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True
ins = {}
for start, end in [(0x2bda7c0, 0x2bdb225), (0x2c08600, 0x2c08ac8),
                   (0x3ed25b0, 0x3ed26d2), (0x2392200, 0x2392308),
                   (0x2c76380, 0x2c766dc)]:
    f, = [x for x in frames if x["start"] == start]
    idx, = [x for x in index if x["start"] == start]
    assert f["end"] == end and idx["fde"] == f["fde"]
    off = start - text["address"] + text["offset"]
    assert 0 <= start - text["address"] < end - text["address"] <= text["size"]
    body = data[off:off + end - start]
    print(hex(start), hex(end), hashlib.sha256(body).hexdigest())
    for i in decoder.disasm(body, start):
        ins[i.address] = i

facts = """
2bdaf5c call 0x2c08600
2c08619 mov r12, rdx
2c08627 call 0x2a8ab70
2c0862c cmp byte ptr [rsp + 0x50], 1
2c08631 jne 0x2c08646
2c08633 mov eax, dword ptr [rsp + 0x61]
2c08637 mov dword ptr [rsp + 0x30], eax
2c0863b movdqu xmm0, xmmword ptr [rsp + 0x51]
2c08641 jmp 0x2c0870c
2c08646 mov eax, dword ptr [r12 + 0x10]
2c0864f movups xmm0, xmmword ptr [r12]
2c08654 movaps xmmword ptr [rsp + 0x20], xmm0
2c0866d mov r13, qword ptr [r14 + 0x3cb0]
2c08677 je 0x2c08712
2c0867d cmp r13, 1
2c08681 jne 0x2c086b7
2c0868a movdqu xmm0, xmmword ptr [rax + 8]
2c08695 movd xmm2, dword ptr [rax + 0x18]
2c0869a pcmpeqb xmm0, xmmword ptr [rsp]
2c0869f pcmpeqb xmm2, xmm1
2c086a3 pand xmm0, xmm2
2c086a7 pmovmskb ecx, xmm0
2c086ab cmp ecx, 0xffff
2c086b1 jne 0x2c08712
2c086b5 jmp 0x2c086f6
2c086cf call 0x4717440
2c086dd call 0x3ed25b0
2c086e2 test al, 1
2c086e4 je 0x2c08712
2c086e9 jae 0x2c08a86
3ed2631 lea rbx, [rdi + rdi*2]
3ed2635 shl rbx, 4
3ed263d movdqu xmm4, xmmword ptr [r8 + rbx + 8]
3ed264d movd xmm5, dword ptr [r8 + rbx + 0x18]
3ed2654 pcmpeqb xmm5, xmm3
3ed2658 pand xmm5, xmm4
3ed2663 cmp r14d, 0xffff
3ed266a jne 0x3ed2600
3ed266c jmp 0x3ed269c
3ed269c mov eax, 1
3ed26a1 mov rdx, rdi
2c086f6 lea rcx, [rdx + rdx*2]
2c086fa shl rcx, 4
2c086fe mov edx, dword ptr [rax + rcx + 0x2c]
2c08706 movdqu xmm0, xmmword ptr [rax + rcx + 0x1c]
2c0870c movdqa xmmword ptr [rsp + 0x20], xmm0
2c0871c je 0x2c0886d
2c08779 mov edx, 0x14
2c0877e mov rdi, r12
2c087a9 jmp 0x2c0885a
2c087be mov rbp, qword ptr [rbp + r14*8 + 0xe8]
2c087cb mov rbp, qword ptr [rsp + 0xc8]
2c087f9 mov edx, 0x14
2c087fe lea rdi, [rsp + 0x20]
2c08829 je 0x2c0885a
2c08846 jb 0x2c0886d
2c0884d mov rbp, qword ptr [rbp + r15*8 + 0xe8]
2c0885f mov word ptr [rax + 0x10], 0x120
2c08865 mov byte ptr [rax], 0xf
2c08868 jmp 0x2c08a74
2c0890a cmp r12, 0x65
2c08914 mov word ptr [rbx + 0x10], 0x158
2c08a0d call 0x2c76380
239228d call 0x2c76380
""".strip().splitlines()


def check(i, expected):
    actual = i.mnemonic + " " + i.op_str
    if actual != expected:
        raise ValueError(f"{i.address:x} {actual} expected {expected}")


for line in facts:
    addr, expected = line.split(" ", 1)
    i = ins[int(addr, 16)]
    check(i, expected)
    print(i.bytes.hex(), line)
for addr in [0x2c08781, 0x2c08803]:
    i = ins[addr]
    assert i.mnemonic == "call" and i.address + i.size + i.disp == 0x64dfb50
    print(hex(addr), i.bytes.hex(), i.mnemonic, i.op_str)
rel, = [r for r in subprocess.check_output(["readelf", "-rW", target], text=True).splitlines()
        if r.startswith("00000000064dfb50 ")]
assert "GLOB_DAT" in rel and "memcmp@" in rel
print(rel)
i = ins[0x2c08631]
bad = bytearray(i.bytes)
bad[0] ^= 1
try:
    check(next(decoder.disasm(bytes(bad), i.address)), "jne 0x2c08646")
except ValueError as exc:
    print("rejected branch mutation", bad.hex(), exc)
else:
    raise AssertionError("corrupt branch accepted")

# Compare at the wrapper limit so a missed rejection has a distinct result word.
# Build synthetic native-layout rows. The independent Rust side gets logical pairs.
width = ins[0x2c08779].operands[1].imm
stride = (1 + ins[0x2c086f6].operands[1].mem.scale) << ins[0x2c086fa].operands[1].imm
source = ins[0x2c0868a].disp
dest = ins[0x2c08706].disp
assert source + width == dest and dest + width == stride
original = bytes(range(width))
alias = bytes([0xaa]) * width
alternate = bytes([0xbb]) * width
expected = []
inputs = bytearray()
for n in range(width + 1):
    candidate = bytearray(original)
    if n < width:
        candidate[n] ^= 0x80
    row = bytes(candidate), alias
    extra = alias, alternate
    for rows, tag, mask in itertools.product(
            [[], [row], [extra, row], [row, extra]], [0, 1], range(8)):
        blocked = [k for j, k in enumerate([original, alias, alternate]) if mask >> j & 1]
        raw = b"".join(bytes([0xcc]) * 8 + k + v for k, v in rows)
        scratch = bytes([tag]) + alternate
        second = original
        if scratch[0] == ins[0x2c0862c].operands[1].imm:
            second = scratch[1:1 + width]
        else:
            for pos in range(0, len(raw), stride):
                if raw[pos + source:pos + source + width] == original:
                    second = raw[pos + dest:pos + dest + width]
                    break
        reject = original in blocked or second in blocked
        word = ins[0x2c0885f if reject else 0x2c08914].operands[1].imm
        expected.append(f"15 {word} None")
        inputs.extend(bytes([tag, len(rows), len(blocked)]) + original + alternate)
        for k, v in rows:
            inputs.extend(k + v)
        inputs.extend(b"".join(blocked))

probe = """
use decision::classify_direct;
use std::io::{self, Read};
fn main() {
    let mut buf = Vec::new();
    io::stdin().read_to_end(&mut buf).unwrap();
    let mut bytes = buf.as_slice();
    while !bytes.is_empty() {
        let [tag, count, size]: [u8; 3] = bytes.split_off(..3).unwrap().try_into().unwrap();
        let mut key = || <[u8; 20]>::try_from(bytes.split_off(..20).unwrap()).unwrap();
        let orig = key();
        let alt = key();
        let rows: Vec<_> = (0..count).map(|_| (key(), key())).collect();
        let blocked: Vec<_> = (0..size).map(|_| key()).collect();
        let d = classify_direct(101, true, &orig, (tag == 1).then_some(&alt), &rows, &blocked);
        println!("{} {} {:?}", d.outer_tag, d.result_word, d.mutation);
    }
}
"""
rust = ["rustc", "+1.95.0"]
print(subprocess.check_output(rust + ["-V"], text=True).strip())
with tempfile.TemporaryDirectory(dir="work") as tmp:
    lib = Path(tmp) / "libdecision.rlib"
    exe = Path(tmp) / "probe"
    flags = rust + ["--edition=2024", "-O"]
    base = Path(tmp) / "libnode115_display_name_decision.rlib"
    src = Path("src/node115-display-name-decision")
    subprocess.run(flags + ["--crate-name", "node115_display_name_decision", "--crate-type=rlib",
                            src / "lib.rs", "-o", base], check=True)
    subprocess.run(flags + ["--crate-name", "decision", "--crate-type=rlib",
                            "--extern", f"node115_display_name_decision={base}",
                            src / "direct/lib.rs", "-o", lib], check=True)
    subprocess.run(flags + ["-L", tmp, "--extern", f"decision={lib}", "-", "-o", exe],
                   input=probe, text=True, check=True)
    actual = subprocess.check_output([exe], input=inputs).decode().splitlines()
assert len(actual) == len(expected)
for j, (got, want) in enumerate(zip(actual, expected)):
    assert got == want, (j, got, want)
print("cases", len(actual), "mismatches 0", {r: actual.count(r) for r in sorted(set(actual))})
