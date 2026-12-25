"""RE-002 #3929. Run from repository root. Static inputs only."""
import hashlib
import json
import re
import struct
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile


def check(condition, label):
    if not condition:
        raise ValueError(label)


def digest(data):
    return hashlib.sha256(data).hexdigest()


target = Path("artifacts/node/115/hl-node")
blob = target.read_bytes()
check(digest(blob) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", "node")
print("node115", digest(blob))
with target.open("rb") as stream:
    elf = ELFFile(stream)
    check(elf["e_machine"] == "EM_X86_64" and elf.little_endian, "ABI")
    sections = [elf.get_section_by_name(name).header for name in
                (".text", ".rodata", ".eh_frame", ".data.rel.ro")]
    rela = elf.get_section_by_name(".rela.dyn")
    slots = {r["r_offset"]: r["r_addend"] for r in rela.iter_relocations()
             if r["r_info_type"] == 8 and r["r_info_sym"] == 0}


def read(va, size):
    for s in sections:
        delta = va - s.sh_addr
        if 0 <= delta <= s.sh_size - size:
            pos = s.sh_offset + delta
            return blob[pos:pos + size]
    raise ValueError(hex(va))


def fde(addr, cie, start, end):
    back, rel, size = struct.unpack("<IiI", read(addr + 4, 12))
    check(addr + 4 - back == cie and (addr + 8 + rel, size) == (start, end - start), "FDE")
    prefix = read(cie + 4, 21)
    check(prefix.startswith(bytes.fromhex("00000000017a5200017810011b")) or
          (prefix.startswith(bytes.fromhex("00000000017a504c5200017810079b"))
           and prefix[20] == 0x1b), "pcrel sdata4")
    print(f"fde {addr:#x} {start:#x}..{end:#x}", read(addr, 16).hex())


display = 0x5bd7df0
caller = 0x5bdbf30
fde(0xfd9000, 0xca6ed8, display, 0x5bd84d3)
fde(0x13c8a0c, 0x103d604, caller, 0x5bdcfbf)
fde(0xfd9854, 0xca6ed8, 0x5bdbd40, 0x5bdbda1)

window = json.loads(Path("research/byte-windows/foundation-eth-api-error-display.json").read_text())["windows"][0]
path = Path(window["source"]["path"])
built = path.read_bytes()
body = read(display, 1763)
check((window["start"], window["end"], len(built)) == (display, display + len(body), len(body)), "bounds")
check(digest(body) == window["target_body_sha256"] and
      digest(built) == window["source"]["body_sha256"], "window hashes")
record = json.loads(Path(window["evidence"]).read_text())["records"][0]
fields = {r["offset"] + j for r in record["relocations"] for j in range(4)}
diff = {i for i, (a, b) in enumerate(zip(body, built)) if a != b}
check(len(fields) == 280 and max(fields) < len(body) and len(diff) == 244 and diff <= fields, "comparison")
print("Display target", digest(body), "candidate", digest(built))
print("raw different", len(diff), "outside 70 four-byte fields", len(diff - fields))
vendor = Path("src/node115-db/vendor/thiserror-impl-2.0.21")
check("proc-macro = true" in (vendor / "Cargo.toml").read_text() and
      str(vendor) in (path.parent / "Cargo.toml").read_text(), "macro patch")
for file, snippet in [("expand", "#ty::#ident #pat => #display"),
                      ("attr", "__formatter.write_str(#fmt)")]:
    data = (vendor / f"src/{file}.rs").read_bytes()
    check(snippet.encode() in data, file)
    print(file, digest(data))
source = (path.parent / "src/lib.rs").read_text().split("pub enum EthApiError {")[1]
attrs = re.findall(r'^    #\[error\((.*)\)\]$', source, re.M)
check(len(attrs) == 37, "variant count")
md = Cs(CS_ARCH_X86, CS_MODE_64)


def decode(start, end):
    ins = list(md.disasm(read(start, end - start), start))
    check(sum(i.size for i in ins) == end - start, "decode")
    return ins


def expect(ins, sequence):
    actual = [i.mnemonic + " " + i.op_str for i in ins]
    check(actual == sequence, str(actual))


def rip(i):
    return i.address + i.size + struct.unpack("<i", i.bytes[-4:])[0]


def dispatch(start, end, table, pre):
    ins = decode(start, end)
    expect(ins[:-4], pre)
    check(ins[-4].mnemonic == "lea" and ins[-4].op_str.startswith("rcx, [rip") and
          rip(ins[-4]) == table, "table")
    expect(ins[-3:], ["movsxd rax, dword ptr [rcx + rax*4]", "add rax, rcx", "jmp rax"])
    return [table + off for off in struct.unpack("<37i", read(table, 148))]


outer = dispatch(caller, 0x5bdbf5a, 0x941b08, [
    "push rbp", "push r15", "push r14", "push r13", "push r12", "push rbx",
    "sub rsp, 0x218", "mov rbx, rsi", "mov r14, rdi", "movzx eax, byte ptr [rsi]"])
inner = dispatch(display, 0x5bd7e07, 0x940e64, ["sub rsp, 0x58", "movzx eax, byte ptr [rdi]"])
expect(decode(0x5bdc8ce, 0x5bdc8e1), ["mov qword ptr [r14 + 0x30], rax",
       "mov qword ptr [r14], 2", "mov qword ptr [r14 + 8], 0"])
check(slots[0x64e2288] == display and slots[0x64befb0] == 0x5bdbd40 and
      struct.unpack("<QQ", read(0x64befa0, 16)) == (24, 8), "RELATIVE")
print("RELATIVE 0x64e2288 -> 0x5bd7df0, 0x64bef98+24 -> 0x5bdbd40")


def result(start):
    ins = decode(start, start + 99)
    expect(ins[:6], [f"mov qword ptr [rsp + {off}], {val}" for off, val in
           [("0x20", "0"), ("0x28", "1"), ("0x30", "0"), ("0x60", "0x60000020")]]
           + ["lea rax, [rsp + 0x20]", "mov qword ptr [rsp + 0x50], rax"])
    check(ins[6].bytes[:3] == b"\x48\x8d\x05" and rip(ins[6]) == 0x64bef98, "writer")
    expect(ins[7:10], ["mov qword ptr [rsp + 0x58], rax", "lea rsi, [rsp + 0x50]", "mov rdi, rbx"])
    call = ins[10]
    check(call.bytes[:2] == b"\xff\x15" and rip(call) == 0x64e2288, "Display call")
    expect(ins[11:12], ["test al, al"])
    check(ins[12].mnemonic == "jne" and 0x5bdcc90 <= rip(ins[12]) < 0x5bdcfbf, "failure")
    expect(ins[13:], ["mov rax, qword ptr [rsp + 0x30]", "mov qword ptr [r14 + 0x28], rax",
                     "movups xmm0, xmmword ptr [rsp + 0x20]", "movups xmmword ptr [r14 + 0x18], xmm0"])
    pos = start + 99
    if read(pos, 1) == b"\xe9":
        expect(decode(pos, pos + 5), ["jmp 0x5bdc8c4"])
        pos = 0x5bdc8c4
    else:
        expect(decode(pos + 10, pos + 15), ["jmp 0x5bdc8ce"])
    check(read(pos, 2) == b"\x48\xb8", "packed result")
    pair = struct.unpack("<Ii", read(pos + 2, 8))
    print(f"block {start:#x} call {call.address:#x} {call.bytes.hex()} store source {pos:#x}",
          read(pos, 10).hex(), *pair)
    return pair


groups = {(5, -32602): [0, 1, 2, 9, 11, 14, 22, 23], (6, -32603): [12, 13],
          (7, -32001): [8, 19], (7, 4444): [6], (7, 4445): [35]}
results = {start: result(start) for start in sorted({outer[t] for tags in groups.values() for t in tags})}


def bind(table):
    for pair, tags in groups.items():
        for tag in tags:
            check(results[table[tag]] == pair, f"tag {tag} result")


bind(outer)
for tag in sorted(t for tags in groups.values() for t in tags):
    arm = inner[tag]
    ins = decode(arm, arm + 29)
    expect(ins[:3], ["mov rdi, qword ptr [rsi]", "mov rax, qword ptr [rsi + 8]",
                    "mov rax, qword ptr [rax + 0x18]"])
    expect(ins[5:], ["add rsp, 0x58", "jmp rax"])
    check(ins[3].bytes[:3] == b"\x48\x8d\x35" and ins[4].bytes[0] == 0xba, "literal ABI")
    addr = rip(ins[3])
    size = int.from_bytes(ins[4].bytes[1:], "little")
    literal = read(addr, size)
    check(literal == json.loads(attrs[tag]).encode(), "source literal")
    print(f"{tag:02} {outer[tag]:#x} {arm:#x} {addr:#x}+{size} {results[outer[tag]][1]} {literal.decode()}")
bad = outer.copy()
bad[6], bad[35] = bad[35], bad[6]
try:
    bind(bad)
except ValueError as error:
    check(str(error) == "tag 6 result", "unexpected control")
    print("PASS swapped caller entries 6/35 rejected:", error)
else:
    raise ValueError("undetected swap")
