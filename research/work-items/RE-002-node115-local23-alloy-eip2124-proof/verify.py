"""Offline RE-002 #3929. Run from repository root with Python 3.11+."""
import binascii
import hashlib
import io
import re
import struct
import tomllib
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")

target = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
raw = Path("artifacts/node/115/hl-node").read_bytes()
sha = lambda b: hashlib.sha256(b).hexdigest()
assert sha(raw) == target
elf = ELFFile(io.BytesIO(raw))
assert elf.little_endian and elf["e_machine"] == "EM_X86_64"
print("RE-002 #3929 node115", target)

vendor = Path("src/node115-db/vendor")
parent = vendor / "alloy-eips-2.1.1"
dep = vendor / "alloy-eip2124-0.2.0"
assert tomllib.loads((parent / "Cargo.toml").read_text())["dependencies"]["alloy-eip2124"]["version"] == "0.2.0"
assert "pub use alloy_eip2124::*;" in (parent / "src/eip2124.rs").read_text()
lock = tomllib.loads((parent / "Cargo.lock").read_text())["package"]
assert {p["name"]: p["version"] for p in lock if p["name"] in ("crc", "alloy-eip2124")} == {
    "crc": "3.4.0", "alloy-eip2124": "0.2.0"}
assert 'name = "alloy-eip2124"' not in (vendor.parent / "Cargo.lock").read_text()
for path, digest in [
    (dep / "Cargo.toml", "afc9fbfaac1fd2a9d290466d9c1e8bfcec9cbe3e98c4ea9ea65470f573646539"),
    (dep / "src/forkid.rs", "0ebb104046057fcd917efbaf5c818ad31038dafe22ea6d45a7ca126416468952"),
    (vendor / "crc-3.4.0/src/lib.rs", "97d79080ae2f26fdf52af11bf6870360dcdba125306bfc09100b1555bfbeef38"),
    (vendor / "crc-3.4.0/src/crc32.rs", "b551bd9523814a6f3dbbfd33d403c4a68cf29303e1b6d31deb11cc0738abeacb"),
]:
    assert sha(path.read_bytes()) == digest
    print(path.relative_to(vendor), digest)

# Generate the reflected ISO-HDLC row independently, then test both layouts.
def entry(n):
    for _ in range(8):
        n = (n >> 1) ^ (0xedb88320 if n & 1 else 0)
    return n


row = [entry(i) for i in range(256)]
packed = struct.pack("<256I", *row)
wide = struct.pack("<256Q", *row)
table, core, wrapper = 0x986340, 0x6305410, 0x63055c0
ro = elf.get_section_by_name(".rodata")
assert packed not in raw and raw.count(wide) == 1
assert ro.data().index(wide) + ro["sh_addr"] == table
print("ISO-HDLC u32 rows=0 u64 rows=1", hex(table), sha(wide))

source = (dep / "src/forkid.rs").read_text()
genesis = bytes.fromhex(re.search(r'MAINNET_GENESIS_HASH: B256 =\s*b256!\("([a-f0-9]+)"', source)[1])
vectors = source.split("fn forkhash() {")[1].split("}")[0]
parts = [genesis] + [int(n).to_bytes(8, "big") for n in re.findall(r'\+= ([\d_]+)u64', vectors)]
assert list(map(len, parts)) == [32, 8, 8]
state = 0
for data, expected in zip(parts, re.findall(r'hex!\("(\w+)"', vectors), strict=True):
    value = state ^ 0xffffffff
    for byte in data:
        value = row[(value ^ byte) & 255] ^ (value >> 8)
    state = binascii.crc32(data, state)
    assert state == value ^ 0xffffffff and state.to_bytes(4, "big").hex() == expected
    print("ForkHash input bytes", len(data), "result", expected)

text = elf.get_section_by_name(".text")
base, buf = text["sh_addr"], text.data()
eh = elf.get_section_by_name(".eh_frame")
frame = eh.data()
assert frame[8:17] == bytes.fromhex("017a5200017810011b")  # zR, pcrel sdata4
md = Cs(CS_ARCH_X86, CS_MODE_64)
instructions = {}
edges = {}
for fde, expected_start, count in [
    (0x102acbc, 0x6300e20, 1), (0x102ad38, 0x6301380, 3),
    (0x102af1c, 0x6302cb0, 1), (0x102af74, 0x6302fb0, 9),
    (0x102b104, core, 0), (0x102b118, wrapper, 0), (0x102b1b4, 0x6305940, 12),
]:
    off = fde - eh["sh_addr"]
    size, back, delta, length = struct.unpack_from("<IIiI", frame, off)
    assert back == off + 4 and 12 <= size <= len(frame) - off - 4
    start = fde + 8 + delta
    assert start == expected_start
    body = buf[start-base:start-base+length]
    calls = []
    pos = start
    for ip, n, op, args in md.disasm_lite(body, start):
        assert ip == pos
        pos += n
        instructions[ip] = (op, args)
        if op in ("call", "jmp") and args in (hex(core), hex(wrapper)):
            edges[ip] = int(args, 16)
            if int(args, 16) == wrapper:
                assert op == "call"
                calls.append(hex(ip))
    assert pos == start + length and len(calls) == count
    print("FDE", hex(fde), hex(start), hex(pos), "calls", count, *calls)

# Independent bytewise search includes overlapping candidates.
found = {}
for m in re.finditer(rb'[\xe8\xe9]', buf):
    i = m.start()
    if i + 5 <= len(buf):
        dest = base + i + 5 + struct.unpack_from("<i", buf, i+1)[0]
        if dest in (core, wrapper):
            found[base+i] = dest
assert found == edges and list(ip for ip in edges if edges[ip] == core) == [wrapper+6]
assert all(struct.pack("<Q", a) not in raw for a in (core, wrapper, table))
assert instructions[wrapper+4] == ("mov", "edx, edx")
assert instructions[wrapper+6] == ("jmp", hex(core))
assert instructions[core+13] == ("test", "rsi, rsi")
assert instructions[core+16] == ("je", "0x63055a8")
assert instructions[0x63055a8] == ("xor", "eax, eax")
assert instructions[0x63055aa][0] == "ret"
for ip, reg, lookup, operands in [
    (0x630543f, "rsi", 0x6305460, "rdx, qword ptr [rsi + rax*8]"),
    (0x63054f6, "rdx", 0x6305504, "rcx, qword ptr [rdx + rax*8]"),
]:
    assert instructions[ip][0] == "lea" and instructions[ip][1].startswith(reg + ", [rip ")
    assert ip + 7 + struct.unpack_from("<i", buf, ip-base+3)[0] == table
    assert instructions[lookup] == ("xor", operands)
    print(hex(ip), "->", hex(table), hex(lookup), operands)
print(hex(wrapper+6), "jmp", hex(core), "absolute qword hits for wrapper/core/table=0")

for ip, op, args in [
    (0x630716d, "cmp", "r14, 0x8b1f"),
    (0x6307174, "je", "0x6307966"),
    (0x6307966, "cmp", "dword ptr [r15 + 0x38], 0"),
    (0x630796b, "jne", "0x6307975"),
    (0x630796d, "mov", "dword ptr [r15 + 0x38], 0xf"),
]:
    assert instructions[ip] == (op, args), (ip, instructions[ip])
    print(hex(ip), op, args)

begin, end = 0x6307975, 0x63079c2
block = buf[begin-base:end-base]
expected = [
    "xor edx, edx", "xor esi, esi", "xor edi, edi",
    "mov dword ptr [rsp + 0x30], r11d", "mov qword ptr [rsp + 0x38], r8",
    "xor r14d, r14d", "xor ebx, ebx", "call 0x63055c0",
    "lea rsi, [rsp + 0x54]", "mov edx, 2", "mov word ptr [rsp + 0x54], 0x8b1f",
    "mov qword ptr [r15 + 0x20], rax", "mov rdi, rax", "call 0x63055c0",
    "mov r13, qword ptr [rsp + 0x38]", "mov r11d, dword ptr [rsp + 0x30]",
    "mov dword ptr [r15 + 8], 0x3f35", "mov qword ptr [r15 + 0x20], rax",
]


def check(data):
    decoded = list(md.disasm_lite(data, begin))
    assert sum(n for _, n, _, _ in decoded) == len(data)
    for (ip, _, op, args), want in zip(decoded, expected, strict=True):
        assert op + " " + args == want, ip
    return decoded


for ip, _, op, args in check(block):
    assert instructions[ip] == (op, args)
    print(hex(ip), op, args)
for offset, mask, site in [(0x6307995, 10, 0x6307994), (0x63079a8, 1, 0x63079a7)]:
    bad = bytearray(block)
    bad[offset-begin] ^= mask
    try:
        check(bad)
    except AssertionError as exc:
        assert exc.args == (site,)
        print("rejected xor", hex(mask), "at", hex(offset), "instruction", hex(site))
    else:
        raise AssertionError("accepted corrupt caller")
