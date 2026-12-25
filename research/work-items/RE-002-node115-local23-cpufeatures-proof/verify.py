"""Static #115 CPUID call-site and feature predicate checks. Run from repo root."""
import hashlib
import io
import json
import struct
import tarfile
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("Run without -O")

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
prior = Path("research/work-items/RE-002-node115-sha2-dispatch-link")


def checked(path, digest):
    data = Path(path).read_bytes()
    assert hashlib.sha256(data).hexdigest() == digest
    return data


node = checked("artifacts/node/115/hl-node", TARGET)
print("node115", TARGET)
elf = ELFFile(io.BytesIO(node))
text = elf.get_section_by_name(".text")
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True


def code(va, size):
    off = va - text["sh_addr"]
    assert 0 <= off <= text["sh_size"] - size
    start = off + text["sh_offset"]
    return node[start:start + size]


report = json.loads(checked(prior / "linked-comparison.json",
                            "4bc62e18c50b8874d9586a9e641d9190a6044a88a09117ecb3c5802d92faa1a0"))
linked = checked(prior / "linked-code.bin",
                 "493f44beb35bfb1609b24629dae193f09de87d1b292883f1a202cf09124acb03")
assert report["target_sha256"] == TARGET
windows = {}
for row in report["records"]:
    if not row["id"].startswith("node115-sha2-dispatch-"):
        continue
    va = int(row["id"].split("-")[-1], 16)
    off, size = row["offset"], row["length"]
    raw = code(va, size)
    assert raw == linked[off:off + size]
    assert hashlib.sha256(raw).hexdigest() == row["sha256"]
    windows[va] = size
assert len(windows) == 8
print("unmasked prior linked sections", len(windows), "equal bytes", sum(windows.values()))


def decode(va, size):
    ins = list(md.disasm(code(va, size), va))
    assert sum(i.size for i in ins) == size
    return ins


def ops(ins):
    return "|".join((i.mnemonic + " " + i.op_str).strip() for i in ins)


def helper(dest):
    body = decode(dest, windows[dest])
    assert windows[dest] == 27
    # XCHG both restores RBX and moves CPUID's EBX into the second output slot.
    assert ops(body[2:9]) == (
        "mov rsi, rbx|cpuid|xchg rbx, rsi|mov dword ptr [rdi], eax|"
        "mov dword ptr [rdi + 4], esi|mov dword ptr [rdi + 8], ecx|"
        "mov dword ptr [rdi + 0xc], edx")
    inputs = {
        "mov eax, esi|xor ecx, ecx": ("esi", 0),
        "mov ecx, edx|mov eax, esi": ("esi", "edx"),
        "mov eax, 1|xor ecx, ecx": (1, 0),
        "mov eax, 7|xor ecx, ecx": (7, 0),
    }[ops(body[:2])]
    result = {"mov rax, rdi|ret": "out", "ret": "leaf.eax"}[ops(body[9:])]
    return inputs, result


def bind(call, regs):
    assert call.mnemonic == "call" and call.size == 5
    dest = call.operands[0].imm
    inputs, result = helper(dest)
    pair = tuple(regs.get(x, x) for x in inputs)
    print(f"{call.address:#x}->{dest:#x} {call.bytes.hex()} inputs={inputs} "
          f"query={pair} rax={result}")
    return pair, result


a = decode(0x5c63e28, 0x5c63eb5 - 0x5c63e28)
s = decode(0x5c63f01, 0x5c63fc6 - 0x5c63f01)
assert ops(decode(0x5c63ed0, 0x31)) == (
    "push rbp|push r15|push r14|push r13|push r12|push rbx|sub rsp, 0x168|"
    "mov qword ptr [rsp + 0xf0], rdi|movzx eax, byte ptr [rip + 0x89a509]|"
    "cmp al, 0xff|je 0x5c63f01|cmp al, 1|je 0x5c63f9b|jmp 0x5c63fc6")
assert ops(decode(0x5c63e10, 0x18)) == (
    "movzx eax, byte ptr [rip + 0x89a5e1]|cmp al, 0xff|je 0x5c63e28|"
    "cmp al, 1|je 0x5c63250|jmp 0x5c5f7b0")
assert ops(a[33:]) == (
    "mov rdx, r15|mov rsi, r14|mov rdi, rbx|lea rsp, [rsp + 0x20]|"
    "pop rbx|pop r12|pop r14|pop r15|pop rbp|je 0x5c5f7b0|jmp 0x5c63250")
assert ops(s[36:-3]) == (
    "mov rdx, r12|mov rsi, r15|je 0x5c63fc6|mov rdi, qword ptr [rsp + 0xf0]|"
    "add rsp, 0x168|pop rbx|pop r12|pop r13|pop r14|pop r15|pop rbp|jmp 0x5c66b90")
assert ops(s[-2:]) == "mov rdx, r12|mov rsi, r15"
assert ops(a[5:11]) == ("sub rsp, 0x20|mov rbx, rdi|mov r14, rsi|mov r15, rdx|"
                         "mov rdi, rsp|mov esi, 1")
assert ops(a[12:16]) == "lea rdi, [rsp + 0x10]|xor r12d, r12d|mov esi, 7|xor edx, edx"
assert ops(s[:3]) == "mov r15, rsi|mov r12, rdx|lea rdi, [rsp + 0x148]"
assert ops(s[4:5]) == "lea rdi, [rsp + 0x158]"
assert bind(a[11], {"esi": 1}) == ((1, 0), "out")
assert bind(a[16], {"esi": 7, "edx": 0}) == ((7, 0), "out")
live = {"esi": "blocks.low32", "edx": "count.low32"}
assert bind(s[3], live) == ((1, 0), "leaf.eax")
assert bind(s[5], {"esi": "leaf1.ebx", "edx": "leaf1.edx"}) == ((7, 0), "leaf.eax")
print("out +0/+4/+8/+12 = eax/ebx/ecx/edx; rsp bases 512=0,16 256=328,344")
# A same-length, same-leaf-name replacement fails even with identical output layout.
call = s[3]
bad = bytes(call.bytes[:1]) + struct.pack("<i", a[11].operands[0].imm - call.address - 5)
print("corrupt rel32")
wrong, _ = bind(next(md.disasm(bad, call.address)), live)
assert wrong == ("blocks.low32", 0) and wrong != (1, 0)
print("REJECT variable leaf at fixed-leaf caller")

for seq, xget, count in [(a, 0x5c63240, 1), (s, 0x5c63ec0, 4)]:
    assert ops(decode(xget, windows[xget])) == "xor ecx, ecx|xgetbv|shl rdx, 0x20|or rax, rdx|ret"
    assert [i.operands[0].imm for i in seq if i.mnemonic == "call"][2:] == [xget] * count
    print(f"xcr0 {xget:#x}", *(hex(i.address) for i in seq if i.mnemonic == "call"
                              and i.operands[0].imm == xget))

# Pin the static slices supporting the two reductions below, including the skip edges.
assert ops(a[17:32]) == (
    "mov ebp, dword ptr [rsp + 8]|mov eax, ebp|not eax|test eax, 0xc000000|"
    "jne 0x5c63e7a|call 0x5c63240|not eax|test al, 6|sete r12b|"
    "mov eax, dword ptr [rsp + 0x14]|and eax, 0x20|shr eax, 5|shr ebp, 0x1c|"
    "and bpl, r12b|and bpl, al")
assert ops(s[6:35]) == (
    "mov ebp, dword ptr [rsp + 0x150]|mov eax, ebp|not eax|test eax, 0xc000000|"
    "jne 0x5c63fb9|call 0x5c63ec0|mov r14, rax|mov r13d, dword ptr [rsp + 0x15c]|"
    "shr r13d, 0x1d|call 0x5c63ec0|mov rbx, rax|mov eax, dword ptr [rsp + 0x154]|"
    "shr eax, 0x1a|and ebx, r14d|shr ebx, 1|and ebx, r13d|and ebx, eax|"
    "call 0x5c63ec0|shr eax, 1|mov r14d, ebp|shr r14d, 9|and r14d, eax|"
    "call 0x5c63ec0|and eax, 2|shr eax, 1|shr ebp, 0x13|and ebp, eax|and ebp, r14d|and ebp, ebx")
for ins, addr, val in [(a[32], 0x64fe3f8, "bpl"), (s[35], 0x64fe3f9, "bpl"), (s[-3], 0x64fe3f9, "0")]:
    assert ins.mnemonic == "mov" and ins.op_str.endswith(", " + val)
    assert ins.address + ins.size + ins.operands[0].mem.disp == addr
    print(f"store {ins.address:#x} {ins.bytes.hex()} -> {addr:#x} {val}")

archive = checked(prior / "cpufeatures-0.2.12.crate", report["inputs"]["cpufeatures"])
with tarfile.open(fileobj=io.BytesIO(archive)) as crate:
    old = crate.extractfile("cpufeatures-0.2.12/src/x86.rs").read().decode()
db = Path("src/node115-db/vendor")
for bits, invocation in [(512, 'avx2_cpuid, "avx2"'), (256, 'shani_cpuid, "sha", "sse2", "ssse3", "sse4.1"')]:
    src = (db / f"sha2-0.10.9/src/sha{bits}/x86.rs").read_text()
    assert f"cpufeatures::new!({invocation});" in src
    assert f'if {invocation.split(",")[0]}::get()' in src
assert "let xmask = 0b11 << 26;" in old
assert '("avx2", "ymm", 1, ebx, 5, 0, ecx, 28)' in old
for feature, field in zip(("sha", "sse2", "ssse3", "sse4.1"),
                          ("1, ebx, 29", "0, edx, 26", "0, ecx, 9", "0, ecx, 19")):
    assert f'("{feature}", "xmm", {field})' in old
assert '"xmm" => $crate::__xgetbv!($cr, 0b10)' in old
assert '"ymm" => $crate::__xgetbv!($cr, 0b110)' in old

# Independent bit vectors, including separate values for each XCR0 sample.
for bits, shifts in [(512, (26, 27, 28, 5, 1, 2)), (256, (26, 27, 9, 19, 26, 29, 1, 1, 1, 1))]:
    total = 1 << len(shifts)
    for n in range(total):
        v = [((n >> j) & 1) << shift for j, shift in enumerate(shifts)]
        ecx = sum(v[:3 if bits == 512 else 4])
        enabled = (~ecx & 0xc000000) == 0
        if bits == 512:
            ebx, x1, x2 = v[3:]
            xmm_ymm = int(enabled and (~(x1 | x2) & 6) == 0)
            out = (ecx >> 28) & xmm_ymm & ((ebx & 32) >> 5)
        else:
            edx, ebx, x1, x2, x3, x4 = v[4:]
            first = ((x1 & x2) >> 1) & (ebx >> 29) & (edx >> 26)
            third = (ecx >> 9) & (x3 >> 1)
            out = (ecx >> 19) & ((x4 & 2) >> 1) & third & first if enabled else 0
        assert out == int(all(v))
    print(f"sha{bits} projected cases={total} published_one=1 published_zero={total-1}")

for version in ("0.2.17", "0.3.1", "0.3.2"):
    base = db if version != "0.3.2" else Path("src/node115-l1-block-number-precompile/vendor")
    root = base / ("cpufeatures-" + version)
    assert f'\nversion = "{version}"' in (root / "Cargo.toml").read_text()
    src = (root / "src/x86.rs").read_text()
    if version == "0.3.2":
        assert '("sha", "sse2", 1, ebx, 29)' in src and '"sse2" => (sse2, 0)' in src
        assert "let sse = (1 << 25) | (1 << 26);" in src
    else:
        assert '("sha", "", 1, ebx, 29)' in src
    for name in ("ssse3", "sse4.1", "sse2"):
        assert f'("{name}", "",' in src
    print(version, "SHA quartet has no XCR0 requirement")
