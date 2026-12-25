"""RE-002 #3929. Read only the authenticated ELF and retained build evidence."""
import json
import struct
from hashlib import sha256
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BUILD = Path("research/work-items/RE-002-node115-deps-wave-alloy-serde")
# Legacy, optional quantity, direct nonce writer, binary sink
ROWS = (
    (0x2331bf0, 0x2967a00, 0x29fe9c0, 0x25e8220),
    (0x44ec9f0, 0x3d3ee70, 0x43c4270, 0x4199e30),
    (0x5b5ea70, 0x4efffd0, 0x4fb2d10, 0x57cf4b0),
)


def digest(data):
    return sha256(data).hexdigest()


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def decode(data, va):
    return list(md.disasm(data, va))


def expect(ins, start, *ops):
    actual = [i.mnemonic + " " + i.op_str for i in ins[start:start+len(ops)]]
    check(actual == list(ops), f"{ins[start].address:#x} {actual}")


def call(i):
    check(i.bytes[0] == 0xe8 and i.size == 5, "direct call")
    return i.address + 5 + struct.unpack_from("<i", i.bytes, 1)[0]


def key(c, k, name):
    expect(c, k-2, "cmp byte ptr [r15 + 0xb], 1", f"jne {c[k+6].address:#x}")
    check(c[k].bytes[:3] == b"\x48\x8d\x35", "RIP lea rsi")
    addr = c[k].address + 7 + struct.unpack_from("<i", c[k].bytes, 3)[0]
    expect(c, k+1, f"mov edx, {len(name)}", "mov rdi, r15")
    check(read(ro, addr, len(name)) == name, "field key")
    return addr


def bind(body, opt, nonce):
    h = decode(body, opt)
    expect(h, 5, "mov rbx, rdi", "cmp dword ptr [rsi], 1", f"jne {h[14].address:#x}",
           "mov rax, qword ptr [rsi + 8]", "mov qword ptr [rsp], rax",
           "mov rsi, rsp", "mov rdi, rbx")
    expect(h, 23, "mov byte ptr [rax + rsi], 0xc0")
    check(h[12].address == opt+33 and call(h[12]) == nonce, "nonce destination mismatch")


def prove(base, opt, integer, sink, wrong):
    c = decode(read(code, base, 0x110), base)
    expect(c, 5, "mov r15, rdx", "mov r14, rsi", "mov rbx, rdi",
           "movabs r12, 0x8000000000000004", "cmp qword ptr [rsi], 1",
           "mov edx, 7", "sbb edx, 0")
    expect(c, 32, "cmp qword ptr [r14], 0", f"je {c[48].address:#x}")
    chain_key = key(c, 36, b"chainId")
    nonce_key = key(c, 50, b"nonce")
    small = base == 0x44ec9f0
    result = "mov rdi, rsp" if small else "lea rdi, [rsp + 8]"
    temp = "0x18" if small else "0x20"
    expect(c, 42, result, "mov rsi, r14", "mov rdx, r15")
    expect(c, 56, "mov rax, qword ptr [r14 + 0x60]",
           f"mov qword ptr [rsp + {temp}], rax", result,
           f"lea rsi, [rsp + {temp}]", "mov rdx, r15")
    slot = "[rsp]" if small else "[rsp + 8]"
    for index in (46, 62):
        expect(c, index, f"cmp qword ptr {slot}, r12")
    check(c[47].mnemonic == c[63].mnemonic == "jne" and
          c[47].op_str == c[63].op_str, "common failure branch")
    nonce = call(c[61])
    check(call(c[45]) == opt and nonce == integer, "Legacy edges")
    print(f"Legacy {base:#x} skip {c[33].address:#x}->{c[48].address:#x} "
          f"chainId@{chain_key:#x} {c[45].address:#x}->{opt:#x} "
          f"nonce@{nonce_key:#x} {c[61].address:#x}->{nonce:#x}")

    row = records[opt]
    check(row["symbol"].startswith("_ZN11alloy_serde8quantity3opt9serialize")
          and row["end"]-opt == 244, "build selection")
    pos = row["source_offset"]
    source = bodies[pos:pos+244]
    target = read(code, opt, 244)
    check(digest(source) == row["source_body_sha256"] and
          digest(target) == row["target_body_sha256"], "body hashes")
    rels = [(r["offset"], r["width"], r["kind"], r["addend"]) for r in row["relocations"]]
    check(rels == [(x, 4, 4, -4) for x in (34, 149, 231)], "PLT32 fields")
    diff = [i for i in range(244) if source[i] != target[i]]
    mask = {x+j for x, *_ in rels for j in range(4)}
    check(set(diff) <= mask and 244-len(diff) == row["raw_equal_bytes"], "raw comparison")
    bind(target, opt, nonce)
    print(f"  target={digest(target)} raw={244-len(diff)}/244 differences={diff}")
    print(f"  Some {opt+33:#x} {target[33:38].hex()} -> {nonce:#x} = nonce")

    u = decode(read(code, nonce, 0xb0), nonce)
    expect(u, 5, "mov r14, rdx", "mov rbx, rdi", "cmp byte ptr [rdx + 0xa], 0",
           f"je {u[29].address:#x}")
    check(call(c[39]) == call(c[53]) == call(u[24]), "string writer")
    expect(u, 29, "mov r12, qword ptr [rsi]", "mov edi, 8")
    expect(u, 35, "bswap r12", "mov qword ptr [rax], r12")
    if small:
        expect(u, 37, "mov ecx, 8", "mov rdi, rbx", "mov rsi, r14", "mov rdx, rax")
        end = u[41]
    else:
        expect(u, 37, "mov edx, 8", "mov rdi, r14", "mov rsi, rax")
        end = u[40]
    check(call(end) == sink, "binary sink")
    print(f"  string={call(u[24]):#x} bswap={u[35].address:#x} "
          f"len8={'ecx' if small else 'edx'} {end.address:#x}->{sink:#x}")

    # Send Some to the next family's valid integer writer inside the mask.
    bad = bytearray(target)
    struct.pack_into("<i", bad, 34, wrong-(opt+38))
    check(all(source[i] == bad[i] for i in range(244) if i not in mask), "mask control")
    try:
        bind(bytes(bad), opt, nonce)
    except ValueError as err:
        if str(err) != "nonce destination mismatch":
            raise
        print(f"  control +34->{wrong:#x} masked=pass rejected={err}")
    else:
        raise ValueError("accepted redirected Some")


def read(section, va, size):
    off = va-section["sh_addr"]
    check(0 <= off <= section["sh_size"]-size, "section bounds")
    start = section["sh_offset"]+off
    return image[start:start+size]


md = Cs(CS_ARCH_X86, CS_MODE_64)
with Path("artifacts/node/115/hl-node").open("rb") as stream:
    image = stream.read()
    check(digest(image) == TARGET, "node #115")
    elf = ELFFile(stream)
    code = elf.get_section_by_name(".text")
    ro = elf.get_section_by_name(".rodata")
catalog = (BUILD/"census.json").read_bytes()
check(digest(catalog) == "858e8a118998083e0b2e954b0fd356eaff3bec57a66ea239e11ae5854ddf54ae", "census")
data = json.loads(catalog)
bodies = (BUILD/"bodies.bin").read_bytes()
check(data["target_sha256"] == TARGET and digest(bodies) == data["bodies_sha256"], "archive")
records = {r["start"]: r for r in data["records"]}
print("RE-002 #3929 node #115", TARGET)
print("all8 alloy-serde 2.6.1 candidate", records[ROWS[0][1]]["source_body_sha256"])
for index, row in enumerate(ROWS):
    prove(*row, wrong=ROWS[(index+1) % len(ROWS)][2])
