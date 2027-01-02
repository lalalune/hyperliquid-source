"""RE-005 #3912. Static #115 comparison. Run from repository root."""
import hashlib
import io
import itertools
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone
import elftools
from elftools.dwarf.callframe import CallFrameInfo
from elftools.dwarf.structs import DWARFStructs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")

packet = Path(__file__).resolve().parent
crate = Path("src/node115-noop-preimage")
image = Path("artifacts/node/115/hl-node")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
assert hashlib.sha256(image.read_bytes()).hexdigest() == digest
print("RE-005 #3912 Linux x86-64 node #115", digest)
print("capstone", capstone.__version__, "pyelftools", elftools.__version__)
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
decoder.detail = True
code = {}
with image.open("rb") as stream:
    elf = ELFFile(stream)
    eh = elf.get_section_by_name(".eh_frame")
    frames = CallFrameInfo(io.BytesIO(eh.data()), eh.data_size, eh["sh_addr"],
                           DWARFStructs(True, 32, 8), for_eh_frame=True)

    def read(va, size):
        stream.seek(next(elf.address_offsets(va, size)))
        data = stream.read(size)
        assert len(data) == size
        return data

    for ptr, start, end in [(0x11efa84, 0x36aa9a0, 0x36aade6),
                            (0x11efad0, 0x36aadf0, 0x36aaf0e),
                            (0x11efb0c, 0x36aaf10, 0x36aaff6),
                            (0xe01bf8, 0x36b1600, 0x36b3f7d)]:
        fde = frames._parse_entry_at(ptr - eh["sh_addr"])
        assert (fde["initial_location"], fde["address_range"]) == (start, end-start)
        body = read(start, end-start)
        ins = list(decoder.disasm(body, start))
        assert ins[-1].address + ins[-1].size == end
        code.update((i.address, i) for i in ins)
        for i in ins:
            if i.group(capstone.CS_GRP_JUMP) and i.operands[0].type == capstone.CS_OP_IMM:
                dest = i.operands[0].imm
                if start <= dest < end:
                    assert dest in code
        print(f"FDE {start:x}..{end:x}", len(ins), hashlib.sha256(body).hexdigest())

    def rip(at):
        i = code[at]
        assert i.mnemonic == "lea" and i.operands[1].mem.base == capstone.x86.X86_REG_RIP
        return at + i.size + i.disp

    table = rip(0x36b161a)
    assert table + int.from_bytes(read(table, 4), "little", signed=True) == 0x36b162a
    key, value = (read(rip(a), 4) for a in (0x36b1654, 0x36b1669))
    assert (key, value) == (b"type", b"noop")
    print(f"table {table:x}[0] -> 36b162a", key, value)

facts = """
36aae0d call 0x36aa9a0
36aae1a call 0x46e1cb0
36aaf2a call 0x36aa9a0
36aaf37 call 0x46e1cb0
36aa9af mov r15, rcx
36aa9b2 mov ebp, edx
36aa9b4 mov rbx, rdi
36aa9f6 call 0x36b1600
36b1605 mov rax, qword ptr [rsi]
36b1608 sub rax, 0x86
36b1613 cmovae rcx, rax
36b1621 movsxd rcx, dword ptr [rax + rcx*4]
36b1625 add rcx, rax
36b1628 jmp rcx
36b1694 jmp 0x36b3a7b
36aaa26 mov r12, qword ptr [r15 + 0x10]
36aaa3e bswap r12
36aaa46 mov qword ptr [rcx + r14], r12
36aaa53 cmp byte ptr [r15 + 0x18], 1
36aaa58 jne 0x36aaab7
36aaa6d mov byte ptr [rcx + r14 + 8], 1
36aaa8d lea rax, [r15 + 0x19]
36aaa96 mov edx, dword ptr [rax + 0x10]
36aaa99 mov dword ptr [rcx + r14 + 0x10], edx
36aaa9e movups xmm0, xmmword ptr [rax]
36aaaa1 movups xmmword ptr [rcx + r14], xmm0
36aaaa6 add r14, 0x14
36aaaaf cmp dword ptr [r15], 1
36aaab3 je 0x36aaadf
36aaab5 jmp 0x36aab2a
36aaaca mov byte ptr [rcx + r14 + 8], 0
36aaad9 cmp dword ptr [r15], 1
36aaadd jne 0x36aab2a
36aaaf3 mov byte ptr [rax + r14], 0
36aab00 mov r15, qword ptr [r15 + 8]
36aab15 bswap r15
36aab1d mov qword ptr [rax + r14], r15
36aabe3 mov edx, 0x20
36aabf1 movaps xmm0, xmmword ptr [rsp + 0x20]
36aabf6 movaps xmm1, xmmword ptr [rsp + 0x30]
36aabfb movaps xmmword ptr [rsp + 0x120], xmm0
36aac03 movaps xmmword ptr [rsp + 0x130], xmm1
36aac32 cmp bpl, 3
36aac36 sete cl
36aac39 mov dl, 0x62
36aac3b sub dl, cl
36aac3d mov byte ptr [rax], dl
36aac55 mov qword ptr [rbx + 8], rax
36aac59 mov qword ptr [rbx + 0x10], 1
36aac61 movaps xmm0, xmmword ptr [rsp + 0x120]
36aac69 movaps xmm1, xmmword ptr [rsp + 0x130]
36aac71 movups xmmword ptr [rbx + 0x18], xmm0
36aac75 movups xmmword ptr [rbx + 0x28], xmm1
36aac79 mov qword ptr [rbx + 0x38], 0x539
""".strip().splitlines()


def check(decoded, log=False):
    for line in facts:
        at, expected = line.split(" ", 1)
        i = decoded[int(at, 16)]
        observed = i.mnemonic + " " + i.op_str
        if observed != expected:
            raise ValueError(f"{at} {observed} != {expected}")
        if log:
            print(at, i.bytes.hex(), observed)


check(code, True)
for at, offset in [(0x36aaa58, 0), (0x36aaab3, 0), (0x36aaadd, 0),
                   (0x36aac32, -1), (0x36aac79, -1)]:
    raw = bytearray(code[at].bytes)
    raw[offset] ^= 1
    changed, = decoder.disasm(bytes(raw), at)
    try:
        check({**code, at: changed})
    except ValueError as error:
        print("rejected", raw.hex(), error)
    else:
        raise AssertionError("undetected mutation")

# Derive input widths and selected output constants from the checked operands.
def field(at, index=1):
    if isinstance(index, bool) or index < 0:
        raise ValueError("field operand index must be non-negative: %r" % (index,))
    operand = code[at].operands[index]
    return slice(operand.mem.disp, operand.mem.disp + operand.size)


def imm(at):
    return code[at].operands[-1].imm


vectors = dict(line.split() for line in (crate / "tests/digest-vectors.txt").read_text().splitlines())
assert len(vectors) == 64
inputs, expected = [], []
seen = set()
prefix = b"\x81\xa4" + key + b"\xa4" + value


def case(record, selector):
    vault = int.from_bytes(record[field(0x36aaa53, 0)], "little") == imm(0x36aaa53)
    guard = 0x36aaaaf if vault else 0x36aaad9
    expiry = int.from_bytes(record[field(guard, 0)], "little") == imm(guard)
    payload = prefix + record[field(0x36aaa26)][::-1]
    payload += bytes([imm(0x36aaa6d if vault else 0x36aaaca)])
    if vault:
        start = code[0x36aaa8d].disp
        payload += record[start:start + imm(0x36aaaa6)]
    if expiry:
        payload += bytes([imm(0x36aaaf3)]) + record[field(0x36aab00)][::-1]
    seen.add(payload.hex())
    source = imm(0x36aac39) - ((selector & 255) == imm(0x36aac32))
    inputs.append(f"{selector} {record.hex()}")
    expected.append(f"{payload.hex()} {vectors[payload.hex()]} {source} {imm(0x36aac79)}")


for nonce, vault, expiry in itertools.product(
        [0, 1, 2**64-1, 0x0123456789abcdef],
        [None, 0, 128, 255], [None, 0, 1, 2**64-1]):
    record = struct.pack("<IIQQB20s", int(expiry is not None), 0xfeedface,
                         42 if expiry is None else expiry, nonce, int(vault is not None),
                         bytes([11 if vault is None else vault])*20)
    for selector in [2, 3, 4, 0xffffff03]:
        case(record, selector)
for tag, expiry_tag in itertools.product(range(256), [0, 1, 2, 257, 65537, 0x80000001, 0xffffffff]):
    case(struct.pack("<IIQQB20s", expiry_tag, 1, 1, 1, tag, b"\x80"*20), 0x100 + tag)
assert seen == set(vectors)
with tempfile.TemporaryDirectory(dir="work") as tmp:
    out = Path(tmp) / "release"
    subprocess.run(["cargo", "+1.95.0", "build", "-j2", "--offline", "--locked",
                    "--release", "--manifest-path", crate / "Cargo.toml",
                    "--target-dir", tmp], check=True)
    subprocess.run(["rustc", "+1.95.0", "--edition=2021", "-O", packet / "probe.rs",
                    "-L", f"dependency={out}/deps", "--extern",
                    f"node115_noop_preimage={out}/libnode115_noop_preimage.rlib",
                    "-o", out / "probe"], check=True)
    output = subprocess.run([out / "probe"], text=True, check=True, capture_output=True,
                            input="\n".join(inputs) + "\n").stdout.splitlines()
    for n, (got, want) in enumerate(zip(output, expected, strict=True)):
        assert got == want, (inputs[n], got, want)
    print("Rust rows", len(output), "distinct vectors", len(seen), "mismatches 0")
    for n in [0, 255, 256, 266, 278]:
        print(inputs[n], "->", output[n])
