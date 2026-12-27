"""RE-002 #3929. Static ELF and vendored-source checks only."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import re
import struct

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_REG_RIP
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("run without -O")

vendor = Path("src/node115-l1-block-number-precompile/vendor")
core = vendor / "core_detect-1.0.0/src"
features = re.findall(r'@FEATURE: (\w+):', (core / "arch/x86.rs").read_text())
drivers = {name: (reg, int(n)) for reg, n, name in re.findall(
    r'enable\(extended_features_(ebx|ecx), (\d+), Feature::(\w+)\);',
    (core / "os/x86.rs").read_text())}
assert 'cache::test(x as u32)' in (core / "lib.rs").read_text()
assert 'static CACHE: [Cache; 2]' in (core / "cache.rs").read_text()
assert '$feature,' in (core / "macros.rs").read_text()
rng = (vendor / "proptest-1.12.0/src/test_runner/rng.rs").read_text()
assert 'assert!(core_detect::is_x86_feature_detected!("rdrand"));' in rng
assert features[2] == 'rdrand'
for index in (16, 22, 19, 25):
    name = features[index]
    print("vendor", index, name, *drivers[name])
assert [drivers[features[i]] for i in (16, 22, 19, 25)] == [
    ('ebx', 16), ('ebx', 31), ('ebx', 26), ('ecx', 14)]

raw = Path("artifacts/node/115/hl-node").read_bytes()
digest = sha256(raw).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", digest)
elf = ELFFile(BytesIO(raw))
assert elf["e_machine"] == "EM_X86_64" and elf.little_endian
text = elf.get_section_by_name(".text")
code = text.data()
assert not re.search(rb'\x0f\xc7[\xf0-\xf7]', code)
print(".text RDRAND opcode candidates=0")
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
ins = {}
frames = elf.get_section_by_name(".eh_frame")
for fde, start, size, expected in (
    (0x131aa28, 0x50d9c50, 1154, "1124ae6ac3bcd21fce5b702fcdb2935d6f71faa4b06ff5165092df015b4f2262"),
    (0xcbd568, 0x160bee0, 136, "d8d1904f6a358c422bc106ddac428d105ef2ffeb8240d05d0275f5d9bc0f3088"),
    (0xfe3804, 0x5cadd50, 1674, "f4cc818ee02b994599bfc53910323d3edf8420d0b404c2e5060faab72524c349"),
    (0xcbd494, 0x160b3a0, 2350, "718fea7a4a812a1427c8f31251273982582b000fe8950a75a9d0d83de4144b6a"),
):
    # These CIEs use PC-relative signed 32-bit initial locations.
    off = frames["sh_offset"] + fde - frames["sh_addr"]
    delta, length = struct.unpack_from("<iI", raw, off + 8)
    assert (fde + 8 + delta, length) == (start, size)
    i = start - text["sh_addr"]
    body = code[i:i + size]
    assert sha256(body).hexdigest() == expected
    rows = list(md.disasm(body, start))
    assert sum(r.size for r in rows) == size
    ins.update((r.address, r) for r in rows)
    print(f"fde={fde:x} start={start:x} size={size} sha256={expected}")

rela = elf.get_section_by_name(".rela.dyn")
slots = {a: v for a, kind, v in struct.iter_unpack("<QQq", rela.data()) if kind == 8}

def link(pc, slot, target):
    r = ins[pc]
    assert r.mnemonic == ("mov" if pc in (0x160bee1, 0x5cae3a1) else "call")
    assert r.operands[-1].mem.base == X86_REG_RIP
    assert pc + r.size + r.disp == slot and slots[slot] == target
    print(f"{pc:x} {r.bytes.hex()} via {slot:x} -> {target:x}")

link(0x50d9cee, 0x64df488, 0x160bee0)
link(0x160bee1, 0x64dfa60, 0x6500098)
link(0x5cae3a1, 0x64dfa60, 0x6500098)
for site in (0x160bf2a, 0x160bf4b):
    link(site, 0x64dfa68, 0x5cadd50)
link(0x50d9da3, 0x64df510, 0x160b3a0)

def check(pc, op):
    r = ins[pc]
    assert (r.mnemonic + " " + r.op_str).strip() == op, hex(pc)
    print(f"{pc:x} {r.bytes.hex()} {op}")

for pc, op in (
    (0x5caddac, "mov eax, 7"), (0x5caddb1, "xor ecx, ecx"),
    (0x5caddb6, "cpuid"), (0x5caddb8, "xchg rbx, r10"),
    (0x5caddd8, "mov r13d, r10d"), (0x5cae160, "mov ecx, 0x80000000"),
    (0x5cae165, "mov eax, r13d"), (0x5cae168, "and eax, 0x10000"),
    (0x5cae179, "lea eax, [rdx + rax*8]"), (0x5cae1c0, "or r12, rdx"),
    (0x5cae1c6, "or rax, 0x2000000"), (0x5cae1cc, "cmp r13, rcx"),
    (0x5cae1cf, "cmovb rax, r12"), (0x5cae3a8, "mov qword ptr [rcx], rax"),
    (0x5cae3c4, "mov qword ptr [rcx + 0x10], rax"),
    (0x5cae3c8, "mov rax, r13"), (0x160bef5, "je 0x160bf09"),
    (0x160beff, "mov al, 4"), (0x160bf07, "jne 0x160bf5e"),
    (0x160bf11, "mov al, 3"), (0x160bf13, "test cx, cx"),
    (0x160bf16, "js 0x160bf5e"), (0x160bf5f, "ret"),
    (0x50d9d83, "mov byte ptr [rsp + 0x15b], al"),
    (0x50d9d95, "lea rdi, [rsp + 0xf0]"),
    (0x160b3b9, "mov r14, rdi"), (0x160b3ca, "je 0x160b612"),
    (0x160b6ad, "movzx eax, word ptr [r14 + 0x6a]"),
    (0x160b704, "mov word ptr [rsp + 0x1fa], ax"),
    (0x160b813, "movzx ebp, byte ptr [r14 + 0x6b]"),
):
    check(pc, op)
assert ins[0x50d9d83].disp - ins[0x50d9d95].disp == ins[0x160b813].disp == 0x6b
for pc, r in ins.items():
    if 0x50d9cf4 <= pc < 0x50d9d83:
        assert r.mnemonic in ("movaps", "movups", "xorps", "mov")
        assert not {"rax", "eax", "ax", "al", "ah"} & {r.reg_name(k) for k in r.regs_access()[1]}

def mask(r):
    assert r.mnemonic == "test"
    return r.operands[1].imm

hot = (ins[0x160bef0], ins[0x160bf01])
cold = (ins[0x160bf30], ins[0x160bf56])
for r in hot + cold:
    print(f"{r.address:x} {r.bytes.hex()} mask={mask(r):x}")
pair = tuple(map(mask, hot))
assert pair == tuple(map(mask, cold)) == (1 << 19, 1 << 25)

# Stable first word, bit 15 set. Compare the two projections of leaf 7.0.
def tags(masks, vendor_layout):
    result = ""
    for case in range(16):
        ebx = sum(((case >> j) & 1) << n for j, n in enumerate((16, 31, 26)))
        regs = {"ebx": ebx, "ecx": (case >> 3) << 14}
        word = (1 << 63) | (1 << 15)
        if vendor_layout:
            for i in (16, 22, 19, 25):
                reg, bit = drivers[features[i]]
                word |= ((regs[reg] >> bit) & 1) << i
        else:
            word |= (ebx & ins[0x5cae168].operands[1].imm) * ins[0x5cae179].operands[1].mem.scale
            if ebx >= ins[0x5cae160].operands[1].imm:
                word |= ins[0x5cae1c6].operands[1].imm
        result += "4" if all(word & m for m in masks) else "3"
    return result

target = tags(pair, False)
vendor_raw = tags(pair, True)
translated = tags(tuple(1 << features.index(n) for n in ("avx512f", "avx512vl")), True)
assert target == translated == "3334333433343334"
assert vendor_raw == "3333333333334444"
print("cases=0..15 target", target, "vendor-raw", vendor_raw, "vendor-remapped", translated)
bad = bytearray(hot[0].bytes)
bad[3] ^= 9  # 0x80000 -> 0x10000
changed = next(md.disasm(bytes(bad), hot[0].address))
wrong = tags((mask(changed), pair[1]), False)
assert mask(changed) != mask(cold[0]) and wrong[3] != target[3]
print(f"corrupt hot={bad.hex()} mask={mask(changed):x} cold={mask(cold[0]):x} case3={wrong[3]} expected=4 REJECT")
