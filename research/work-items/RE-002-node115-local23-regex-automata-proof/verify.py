"""Offline #115 consumer and relocation check. Run from the repository root."""
from hashlib import sha256
from pathlib import Path
from struct import iter_unpack, pack, unpack_from
import json

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile


def check(condition, why):
    if not condition:
        raise ValueError(why)


def digest(data):
    return sha256(data).hexdigest()


node = Path("artifacts/node/115/hl-node")
image = node.read_bytes()
check(digest(image) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", "node")
print("node115", digest(image))
with node.open("rb") as stream:
    elf = ELFFile(stream)
    check(elf["e_machine"] == "EM_X86_64" and elf.little_endian, "ELF")
    sections = [elf.get_section_by_name(s) for s in
                (".text", ".eh_frame", ".gcc_except_table")]
    rela = elf.get_section_by_name(".rela.dyn").data()


def read(va, size):
    for section in sections:
        off = va - section["sh_addr"]
        if 0 <= off <= section["sh_size"] - size:
            start = off + section["sh_offset"]
            return image[start:start + size]
    raise ValueError(hex(va))


rx = Path("src/node115-db/vendor/regex-automata-0.4.19")
net = Path("src/net-utils/vendor")
for path, expected in [
    (rx / "Cargo.toml", "62827f21daccd70af4743ae9ce41a4803a7d5f5fb3a5d0c198b23da552302381"),
    (rx / "src/util/determinize/state.rs", "a850af545b7d0bd706f0bf72fdba504b6efdeea181763657109e10fef53aa88d"),
    (net / "rayon-core-1.12.1/src/registry.rs", "bcfedc6d51eade2bedc30271ab8b21e98700e45f74bd8967d02ae6fe17f73a94"),
    (net / "crossbeam-deque-0.8.8/src/deque.rs", "a27666f94a281fc34337b60f86ea67838575546ce7ce9c2a89c7cb176034ddfe"),
]:
    check(digest(path.read_bytes()) == expected, str(path))
    print(path.name, expected)

key = "node115-w20-unattributed-a-1529ed0"


def row(file, group="windows"):
    match, = (r for r in json.loads(Path(file).read_bytes())[group] if r["id"] == key)
    return match


window = row("research/byte-windows/dep-rust-core-02.json")
catalogue = row("research/catalogue/byte-coverage.json")
source = window["source"]
prior = Path(source["path"])
record = row(prior.with_name("linked-comparison.json"), "records")
check("regex_automata..util..determinize..state..State" in record["symbol"], "candidate")
drop = 0x1529ed0
linked = prior.read_bytes()[source["offset"]:source["offset"] + source["length"]]
target = read(drop, 240)
for w in (window, catalogue):
    check((w["start"], w["end"], w["target_body_sha256"]) ==
          (drop, drop + 240, digest(target)), "target window")
check(digest(linked) == source["body_sha256"] == record["linked_sha256"], "source window")
diff = [i for i, (a, b) in enumerate(zip(linked, target, strict=True)) if a != b]
check(not diff, "linked comparison")
print("1529ed0 linked", digest(linked), "target", digest(target), "diff", diff)

# Both CIEs specify pcrel sdata4. Only zPLR has an LSDA field here.
decoder = Cs(CS_ARCH_X86, CS_MODE_64)
decoder.detail = True
instructions = {}


def frame(fde, start, end):
    size, delta, pc, extent, aug = unpack_from("<IIiiB", read(fde, 17))
    cie = fde + 4 - delta
    check((pc + fde + 8, extent) == (start, end - start) and size >= 13 + aug, "FDE")
    if cie == 0x103d604:
        header = read(cie, 25)
        check(header[9:14] == b"zPLR\0" and header[23:25] == b"\x1b\x1b" and aug == 4, "zPLR")
        lsda = fde + 17 + unpack_from("<i", read(fde + 17, 4))[0]
    else:
        check(cie == 0xca6ed8 and read(cie, 17)[16] == 27 and aug == 0, "zR")
        lsda = 0
    body = read(start, extent)
    decoded = list(decoder.disasm(body, start))
    check(sum(i.size for i in decoded) == extent, "decode")
    instructions.update((i.address, i) for i in decoded)
    print(f"fde={fde:x} {start:x}..{end:x} lsda={lsda:x} sha256={digest(body)}")
    return lsda


caller = 0x15125f0
lsda = frame(0x104be7c, caller, 0x15136aa)
frame(0x1051f70, 0x156ba40, 0x156bc95)
frame(0xcb5460, 0x153e850, 0x153e993)
frame(0x10494a4, 0x14e5d60, 0x14e5e62)
frame(0x10494d4, 0x14e5e70, 0x14e5f72)
frame(0x104c824, drop, drop + 240)
frame(0x13c711c, 0x5bc29c0, 0x5bc2a7a)
frame(0xcab768, 0x14670a0, 0x14670ca)


def uleb(buf, pos):
    value = 0
    for shift in range(0, 64, 7):
        byte = buf[pos]
        pos += 1
        value |= (byte & 127) << shift
        if byte < 128:
            return value, pos
    raise ValueError("ULEB")


def landing(table):
    check(table[:2] == b"\xff\x9b", "LPStart/TType")
    _, pos = uleb(table, 2)
    check(table[pos] == 1, "call-site encoding")
    length, pos = uleb(table, pos + 1)
    end = pos + length
    rows = []
    while pos < end:
        start, pos = uleb(table, pos)
        size, pos = uleb(table, pos)
        pad, pos = uleb(table, pos)
        action, pos = uleb(table, pos)
        rows.append((caller + start, caller + start + size, caller + pad, action))
    check(pos == end, "call-site extent")
    for call, expected in [(0x15126f4, 0x151358a), (0x15127b5, 0x1513580)]:
        match, = (r for r in rows if r[0] <= call < r[1])
        check(match[2:] == (expected, 0), "cleanup landing")
        yield match


table = read(lsda, 256)
for lo, hi, pad, action in landing(table):
    print(f"LSDA [{lo:x},{hi:x}) -> {pad:x} action={action}")

# Decode from FDE boundaries, including the two exceptional control flows.
def verify_ops(lines):
    for line in lines.strip().splitlines():
        addr, expected = line.split(" ", 1)
        i = instructions[int(addr, 16)]
        actual = i.mnemonic + " " + i.op_str
        check(actual == expected, f"{addr} {actual}")
        print(addr, i.bytes.hex(), actual)


verify_ops("""
1512657 lea rdi, [rsp + 0x280]
1512667 call 0x156ba40
151268c mov rax, qword ptr [rsp + 0x2a8]
1512694 mov qword ptr [rsp + 0x190], rax
151269c movups xmm0, xmmword ptr [rsp + 0x298]
15126a4 movaps xmmword ptr [rsp + 0x180], xmm0
15126e7 lea rdi, [rsp + 0x280]
15126f4 call 0x153e850
1512706 movups xmm1, xmmword ptr [rsp + 0x290]
151270e movups xmm2, xmmword ptr [rsp + 0x2a0]
1512716 movaps xmmword ptr [rsp + 0x1f0], xmm2
151271e movaps xmmword ptr [rsp + 0x1e0], xmm1
1512746 mov rax, qword ptr [rsp + 0x1f8]
151274e mov qword ptr [rsp + 0x1b0], rax
1512756 movups xmm0, xmmword ptr [rsp + 0x1e8]
151275e movaps xmmword ptr [rsp + 0x1a0], xmm0
15127b5 call 0x15332d0
1513580 mov r15, rax
1513583 mov bl, 1
1513585 jmp 0x1513667
151358a mov r15, rax
151358d lea rdi, [rsp + 0x280]
1513595 call 0x1569b00
151359a lea rdi, [rsp + 0x180]
15135a2 call 0x1529ed0
1513667 lea rdi, [rsp + 0x1a0]
151366f call 0x1529ed0
156bae0 mov rax, qword ptr [rsp + 0x28]
156bae8 je 0x156bb69
156baf5 lea r13, [rcx + rax]
156baf9 add r13, 8
156bb15 call 0x14e5d60
156bb1a mov rax, qword ptr [rsp + 0x40]
156bb1f lock inc qword ptr [rax]
156bb29 movzx ecx, byte ptr [rsp + 0x58]
156bb51 mov qword ptr [r13 + r15 - 8], rax
156bb56 mov byte ptr [r13 + r15], cl
156bb5e add r15, 0x10
156bb95 call 0x14e5e70
156bb9f lock inc qword ptr [rax]
156bbd1 mov qword ptr [rbx + r15 - 8], rax
156bbd6 mov byte ptr [rbx + r15], cl
156bc09 mov r8, qword ptr [rsp + 0x28]
156bc0e mov qword ptr [rdi + 0x20], r8
156bc17 mov qword ptr [rdi + 0x28], r8
156bc1f mov qword ptr [rdi + 0x18], rsi
153e8a1 mov rax, qword ptr [rdi + 0x20]
153e8ac lea rbp, [rcx + rax]
153e8b0 add rbp, 8
153e8d5 call 0x14e5d60
153e8da mov rax, qword ptr [rsp + 0x10]
153e8df lock inc qword ptr [rax]
153e8e9 movzx ecx, byte ptr [rsp + 0x28]
153e919 mov qword ptr [rbp + r14 - 8], rax
153e91e mov byte ptr [rbp + r14], cl
153e926 mov qword ptr [rdx + 0x28], r15
153e92a add r14, 0x10
14e5da1 mov qword ptr [rax + 8], 0x40
14e5dba mov qword ptr [rsp + 0x80], rax
14e5dc5 movaps xmmword ptr [rsp + 0x100], xmm0
14e5dcd mov edi, 0x180
14e5e05 mov byte ptr [rbx + 0x18], 0
14e5edd mov edi, 0x180
14e5f15 mov byte ptr [rbx + 0x18], 1
1529f17 add r12, 0x10
1529f21 mov rax, qword ptr [rbx + r12]
1529f25 lock dec qword ptr [rax]
1529f29 jne 0x1529f10
1529f2b lea rdi, [rbx + r12]
1529f2f call rbp
1529fb6 call rbp
5bc29c4 mov rbx, qword ptr [rdi]
5bc29c7 mov rax, qword ptr [rbx + 0x108]
5bc29ce mov r14, qword ptr [rbx + 0x80]
5bc29d5 and r14, 0xfffffffffffffff8
5bc29d9 mov rsi, qword ptr [r14 + 8]
5bc29dd cmp qword ptr [rbx + 0x100], rax
5bc29f5 shl rsi, 4
5bc2a01 mov esi, 0x10
5bc2a17 lock dec qword ptr [rbx + 8]
5bc2a1e mov esi, 0x180
5bc2a26 mov edx, 7
14670ac mov rsi, qword ptr [rax + 8]
14670b0 lock dec qword ptr [rdi + 8]
14670b7 add rsi, 0x17
14670bb and rsi, 0xfffffffffffffff8
""")


def slot(i):
    return i.address + i.size + i.disp


def relative(addr):
    value, = (v for a, kind, v in iter_unpack("<QQq", rela) if a == addr and kind == 8)
    return value


def check_release(body):
    load = next(decoder.disasm(body[46:], drop + 46))
    check(load.mnemonic == "mov" and load.op_str.startswith("rbp, qword ptr [rip"), "load")
    check(relative(slot(load)) == 0x5bc29c0, "queue release binding")
    return slot(load)


actual = check_release(target)
field, = (f for f in record["fields"] if f["offset"] == 49)
check((field["kind"], field["destination"], field["addend"]) == (9, actual, -4), "GOT")
other, = field["support"]["compiler_candidates"]
proof = field["support"]["compiler_proof"]
check(relative(other) == 0x14670a0 and proof["size"] == 42, "slice helper")
helper = bytearray(read(relative(other), 42))
check(instructions[0x14670c3].disp_offset == 2, "helper displacement")
helper[37:41] = bytes(4)
check(digest(helper) == proof["compiler"], "unplaced slice helper")
print(f"drop+49 GOT {actual:x}->{relative(actual):x} alternative {other:x}->{relative(other):x}")
print("slice helper unplaced", digest(helper))
for va in (0x1529f52, 0x5bc29fb, 0x5bc2a0b, 0x5bc2a32, 0x14670c3):
    ins = instructions[va]
    check(slot(ins) == 0x64df4a0 and ins.mnemonic in ("call", "jmp"), "shared deallocation")
    print(f"{va:x} {ins.bytes.hex()} {ins.mnemonic} GOT {slot(ins):x}->{relative(slot(ins)):x}")

# Restore only the source-supported GOT destination in the archived comparison.
trial = bytearray(linked)
trial[49:53] = pack("<i", other - (drop + 53))
offsets = [i for i, x in enumerate(trial) if target[i] != x]
check(offsets == [49, 50], "candidate differences")
print("slice substitution", trial[49:53].hex(), "target", target[49:53].hex(), "diff", offsets)


def reject(fn, reason):
    try:
        fn()
    except ValueError as exc:
        check(str(exc) == reason, "unexpected rejection")
        print("REJECT", reason)
    else:
        raise ValueError("missed corruption")


reject(lambda: check_release(trial), "queue release binding")
damaged = bytearray(table)
damaged[15] ^= 1
reject(lambda: list(landing(damaged)), "cleanup landing")
print("PASS two cleanup edges, queue release, slice attribution excluded at these sites")
