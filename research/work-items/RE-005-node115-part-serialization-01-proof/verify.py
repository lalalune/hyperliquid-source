"""Run from checkout root. Execute only freshly built Rust."""
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
from subprocess import check_output
import sys

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    sys.exit("assertions required")
packet = Path(__file__).resolve().parent
src = Path("src/node115-gossip-response-v2-envelope")
out = Path("work/part01")
target = Path("artifacts/node/115/hl-node")
digest = sha256(target.read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print(digest, "capstone", cs.__version__)
print("lib.rs", sha256((src / "src/lib.rs").read_bytes()).hexdigest())
with target.open("rb") as f:
    elf = ELFFile(f)
    sections = [elf.get_section_by_name(n) for n in (".eh_frame", ".text", ".rodata")]
    def read(section, va, size):
        s = sections[section]
        offset = va - s["sh_addr"]
        assert 0 <= offset <= s["sh_size"] - size
        f.seek(s["sh_offset"] + offset)
        return f.read(size)

    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    ins = {}
    for address, start, size in [(0xfc60bc, 0x5aac7c0, 1122), (0xfc5f8c, 0x5aabd20, 602)]:
        header = read(0, address, 16)
        length, back, delta, span = unpack_from("<IIiI", header)
        assert length >= 12 and address + 4 - back == 0xca6ed8
        assert read(0, 0xca6ed8 + 8, 9) == bytes.fromhex("017a5200017810011b")
        assert (address + 8 + delta, span) == (start, size)
        print("FDE", hex(address), header.hex(), hex(start), span)
        body = list(md.disasm(read(1, start, size), start))
        assert body[-1].address + body[-1].size == start + size
        local = {i.address for i in body}
        for i in body:
            if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
                assert i.operands[0].imm in local
            ins[i.address] = i

    def check(va, op):
        i = ins[va]
        print(hex(va), i.bytes.hex(), i.mnemonic, i.op_str)
        assert i.mnemonic + " " + i.op_str == op

    def pointer(va, register):
        i = ins[va]
        assert i.mnemonic == "lea" and i.reg_name(i.operands[0].reg) == register
        mem = i.operands[1].mem
        assert mem.base == cs.x86.X86_REG_RIP
        print(hex(va), i.bytes.hex(), i.mnemonic, i.op_str)
        return va + i.size + mem.disp

    for va, op in [
        (0x5aac7d5, "call 0x5821150"), (0x5aac7fb, "cmp eax, 2"),
        (0x5aac7fe, "jne 0x5aac9ba"), (0x5aac9ba, "mov byte ptr [rbx + 8], 5"),
        (0x5aac9be, "mov dword ptr [rbx + 0xc], eax"),
        (0x5aac9db, "jmp 0x5aacaa4"), (0x5aac85e, "movzx edi, byte ptr [rsi]"),
        (0x5aac871, "je 0x5aaca51"), (0x5aac877, "cmp edi, 1"),
        (0x5aac87a, "jne 0x5aaca7f"), (0x5aaca7f, "mov sil, 5"),
        (0x5aac886, "call 0x5aabd20"), (0x5aabe09, "movzx esi, byte ptr [rdi]"),
        (0x5aabe1c, "je 0x5aabee9"), (0x5aabe22, "cmp esi, 1"),
        (0x5aabe25, "jne 0x5aabf14"), (0x5aabf14, "mov dl, 5"),
        (0x5aabf4a, "mov dword ptr [rbx + 0xc], esi"),
        (0x5aabf61, "mov qword ptr [rbx], 2"),
        (0x5aac8a0, "mov edi, dword ptr [rsp + 0xc]"),
        (0x5aac8b3, "cmp r10, 2"), (0x5aac8b7, "je 0x5aaca8c"),
        (0x5aaca8c, "mov byte ptr [rbx + 8], sil"),
        (0x5aaca99, "mov dword ptr [rbx + 0xc], edi"),
        (0x5aaca9c, "mov qword ptr [rbx + 0x10], rdx"),
        (0x5aacaa0, "mov qword ptr [rbx + 0x18], rcx"),
        (0x5aacaa4, "mov qword ptr [rbx + 0x20], rax"),
        (0x5aacc0b, "mov qword ptr [rbx], 5"),
    ]:
        check(va, op)

    def context(name, reg, length, bounds, high):
        addr = pointer(name, reg)
        n = ins[length].operands[1].imm
        check(length, ("mov qword ptr [rbx + 0x18], " if high == 2 else "mov ecx, ") + hex(n))
        label = read(2, addr, n).decode()
        descriptor = pointer(bounds, "rax")
        data = read(2, descriptor, 16)
        kind, lo, hi = unpack_from("<QII", data)
        assert (kind, lo, hi) == (0, 0, high)
        print(hex(addr), label, hex(descriptor), data.hex())
        return f"{label} {lo}..={hi}"

    tag = context(0x5aac9c1, "rax", 0x5aac9cc, 0x5aac9d4, 2)
    outer = context(0x5aaca82, "rdx", 0x5aac845, 0x5aac84a, 1)
    inner = context(0x5aabf16, "rdi", 0x5aabdf7, 0x5aabdf0, 1)

cases = {}
def case(data, result, charge, limit=None, left=1):
    if isinstance(left, bool) or not 0 <= left <= len(data):
        raise ValueError("case left out of data: %r" % (left,))
    key = f"{charge if limit is None else limit} {data.hex()}"
    assert key not in cases
    cases[key] = f"{result} {len(data)-left} {charge}"

for n in range(2, 256):
    case(bytes([2, n, 99]), f"{outer} {n}", 5)
    case(bytes([2, 1, 0, 1, 2, 3, n, 99]), f"{inner} {n}", 38)
for n in (3, 250, 251, 65535, 65536, 2**32-1):
    for width in (0, 2, 4):
        if width == 0 and n > 250 or width == 2 and n > 65535:
            continue
        wire = bytes([n]) if not width else bytes([250 + width//2]) + n.to_bytes(width, "little")
        case(wire + b"c", f"{tag} {n}", 4)
for prefix, charge in [(bytes([2]), 5), (bytes([2, 1, 0, 1, 2, 3]), 38)]:
    case(prefix, "read", charge, left=0)
    case(prefix + bytes([255]), "read", charge, limit=charge-1)
    case(prefix + bytes([0, 99]), "ok", charge)
case(bytes([253]), "read", 4, left=0)
case(bytes([2, 1, 0, 1, 2, 3, 1, 99]), "read", 46, limit=45)
case(bytes([2, 1, 0, 1, 2, 3, 1, 7, 99]), "ok", 46)
print(check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
for profile in ("debug", "release"):
    cmd = ["cargo", "+1.95.0", "build", "--lib", "-j2", "--offline", "--locked",
           "--manifest-path", src / "Cargo.toml", "--target-dir", out]
    check_output(cmd + (["--release"] if profile == "release" else []))
    build = out / profile
    crate = "node115_gossip_response_v2_envelope"
    exe = out / ("diagnostic-" + profile)
    check_output(["rustc", "+1.95.0", "--edition=2024", packet / "probe.rs",
                  "-L", f"dependency={build}/deps", "--extern",
                  f"{crate}={build}/lib{crate}.rlib", "-o", exe])
    rows = check_output([exe], input="".join(k+"\n" for k in cases), text=True)
    for j, ((key, expected), actual) in enumerate(zip(cases.items(), rows.splitlines(), strict=True)):
        assert actual == expected, (key, expected, actual)
        if j < 2 or j >= 506:
            print(key, "=>", actual)
    print(profile, len(cases), "matched", sha256(rows.encode()).hexdigest())
