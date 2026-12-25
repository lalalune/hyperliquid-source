"""Offline RE-002 #3929. Run from the repository root with Python 3."""
import hashlib
import re
import struct
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


vendor = Path("src/node115-db/vendor")
macro = vendor / "alloy-tx-macros-2.6.1"
consensus = vendor / "alloy-consensus-2.1.1"
derive = vendor / "serde_derive-1.0.228/src/ser.rs"
sources = [macro / p for p in ("Cargo.toml", "src/serde.rs", "src/parse.rs", "CHANGELOG.md")]
sources += [consensus / p for p in ("Cargo.toml", "Cargo.lock", "src/lib.rs",
                                    "src/transaction/envelope.rs")] + [derive]
source_hash = sha(b"".join(hashlib.sha256(p.read_bytes()).digest() for p in sources))
require(source_hash == "398f2642609d93ddd364263822d44598efddb1c75bf38c71fa8a86adec0a8be2", "source digest")
print("source SHA256 of ordered binary SHA256s", source_hash)
serde = (macro / "src/serde.rs").read_text()
env = (consensus / "src/transaction/envelope.rs").read_text()
variants = re.findall(r'#\[envelope\(ty = (\d+)\)\]\s+(\w+)\(Signed<', env)
require(len(variants) == 5 and "derive(Clone, Debug, TransactionEnvelope)" in env
        and "pub use alloy_tx_macros::TransactionEnvelope;" in (consensus / "src/lib.rs").read_text()
        and 'name = "alloy-tx-macros"\nversion = "2.1.1"' in (consensus / "Cargo.lock").read_text(),
        "consumer")
require("UntaggedTxTypesRef::<'_, #unwrapped_generics>::from(self).serialize(serializer)" in serde
        and "Self::Tagged(TaggedTxTypesRef::#typed_names(value))" in serde
        and 'format!("0x{tx_type_hex}")' in (macro / "src/parse.rs").read_text()
        and re.search(r'#enum_ident_str,\s+#variant_ident_str,\s+#tag,\s+#variant_name,', derive.read_text()),
        "generated Serde path")
print("consumer lock 2.1.1 | vendor 2.6.1 Serialize via TaggedTxTypesRef")

path = Path("artifacts/node/115/hl-node")
data = path.read_bytes()
digest = sha(data)
require(digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", "ELF")
print("node #115", digest)
with path.open("rb") as stream:
    elf = ELFFile(stream)
    sections = {s.name: (s["sh_addr"], s["sh_offset"], s["sh_size"]) for s in elf.iter_sections()}
    plt = elf.get_section_by_name(".rela.plt")
    symbols = elf.get_section(plt["sh_link"])
    rela = elf.get_section_by_name(".rela.dyn")
    memcpy, = [addr for addr, info, addend in struct.iter_unpack("<QQq", rela.data())
               if info & 0xffffffff == 6 and symbols.get_symbol(info >> 32).name == "memcpy"]
    resume, = [r["r_offset"] for r in plt.iter_relocations()
               if r["r_info_type"] == 7 and symbols.get_symbol(r["r_info_sym"]).name == "_Unwind_Resume"]


def read(section, va, n):
    start, offset, size = sections[section]
    require(start <= va <= start + size - n, section)
    pos = offset + va - start
    return data[pos:pos+n]


# Decode only the checked zPLR CIE and its PC-relative signed fields.
fde = 0x10ef0f8
raw = read(".eh_frame", fde, 21)
length, back, delta, size, aug, lsda_delta = struct.unpack("<IIiIBi", raw)
cie = fde + 4 - back
header = read(".eh_frame", cie, 25)
require(header[4:19] == bytes(4) + b"\x01zPLR\0\x01\x78\x10\x07\x9b"
        and header[23:] == b"\x1b\x1b" and length == 80 and aug == 4, "CIE/FDE")
base = fde + 8 + delta
lsda = fde + 17 + lsda_delta
body = read(".text", base, size)
require((base, size, lsda) == (0x22d9da0, 2543, 0x20bb00), "writer bounds")
print(f"CIE {cie:x} FDE {fde:x} {raw.hex()} body {base:x}..{base+size:x} SHA256 {sha(body)}")
table = bytearray(read(".gcc_except_table", lsda, 0xe0))


def rows(buf):
    pos = 0

    def uleb():
        nonlocal pos
        value = 0
        for shift in range(0, 64, 7):
            b = buf[pos]
            pos += 1
            value |= (b & 127) << shift
            if b < 128:
                return value
        raise ValueError("ULEB")

    require(buf[:2] == b"\xff\x9b", "LSDA header")
    pos = 2
    type_offset = uleb()
    require(pos + type_offset == 0xe0 and uleb() == 1, "call-site encoding")
    length = uleb()
    end = pos + length
    result = []
    while pos < end:
        row = pos
        start, count = base + uleb(), uleb()
        field = pos
        landing, action = uleb(), uleb()
        result.append((start, start+count, base+landing if landing else 0, action, row, field, pos))
    require(pos == end == 0xdc, "call-site size")
    return result


def lookup(entries, call):
    entry, = [r for r in entries if r[0] <= call and call + 5 <= r[1]]
    return entry


md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
code = {i.address: i for i in md.disasm(body, base)}
for addr in (0x299df35, 0x2303760, 0x23036b0, 0x23042a0):
    code.update((i.address, i) for i in md.disasm(read(".text", addr, 48), addr))


def seq(addr, *lines):
    for line in lines:
        ins = code[addr]
        require(ins.mnemonic + " " + ins.op_str == line, f"{addr:x} expected {line}")
        addr += ins.size
    return addr


def rip(ins):
    return ins.address + ins.size + ins.operands[-1].mem.disp


seq(0x299df35, "lea rdi, [rbx + 0x30]", "mov rsi, rsp", "call 0x22d9da0")
seq(0x22d9db1, "mov rbx, rsi", "mov rsi, rdi", "lea rdi, [rsp + 0x140]", "call 0x22b32a0")
print("caller 299df3c inner +30 -> 22d9da0 | 22d9dbf -> 22b32a0 dst rsp+140")
seq(0x22da5d4, "lea rdi, [rsp + 0x2d0]", "call 0x23013d0", "mov rax, rbx")
seq(0x22da771, "mov rbx, rax", "lea rdi, [rsp + 0x2d0]", "call 0x23013d0",
    "mov rdi, rbx", "call 0x63f0a50")
jump = next(md.disasm(read(".plt", 0x63f0a50, 6), 0x63f0a50))
require(jump.mnemonic == "jmp" and rip(jump) == resume, "resume PLT")

# Final serializer dispatch. Read each signed offset from the linked table.
jt = rip(code[0x22da035])
seq(0x22da03c, "movsxd rcx, dword ptr [rax + rcx*4]", "add rcx, rax", "jmp rcx")
arms = [jt + n for n in struct.unpack("<5i", read(".rodata", jt, 20))]
helpers = [None, 0x2303760, 0x23036b0, 0x23042a0, 0x230fec0]
guards = [None, 0x68, 0x78, 0, 0x90]
calls = []
for tag, name in variants:
    k = int(tag)
    arm = arms[k]
    if k == 0:
        seq(arm, "lea rdi, [rsp + 0x2e0]")
    elif k == 3:
        seq(arm, "lea rax, [rsp + 0x2d0]", "mov qword ptr [rsp + 8], rax", "mov qword ptr [rsp], 3")
        seq(0x23042a4, "mov rax, qword ptr [rdi]", "cmp rax, 3", "je 0x23042c2")
    else:
        off = guards[k]
        seq(arm, "movabs r12, 0x8000000000000000", "lea rsi, [rsp + 0x2e0]",
            "mov qword ptr [rsp], rsi", f"mov qword ptr [rsp + {off:#x}], r12")
        if k in (1, 2):
            seq(helpers[k]+11, f"mov r15, qword ptr [rdi + {off:#x}]", "mov rax, r15",
                "neg rax", f"jno {helpers[k]+0x26:#x}")
    block = [i for a, i in code.items() if arm <= a < arm+0x100]
    idx, = [j for j, i in enumerate(block) if i.mnemonic == "lea" and rip(i) == 0x5eaa10]
    if k:
        dst, = [i.address for i in block[:idx] if i.mnemonic == "lea" and i.op_str == "r15, [rsp + 0x140]"]
        width = [0, 0xa0, 0xb0, 0x120, 0xc0][k]
        copy = seq(dst, "lea r15, [rsp + 0x140]", "mov rsi, rsp", f"mov edx, {width:#x}", "mov rdi, r15")
        require(code[copy].mnemonic == "call" and rip(code[copy]) == memcpy
                and guards[k]+8 <= width, "guard copy")
        print(f"  {copy:x} memcpy@{memcpy:x} rsp -> rsp+140 n={width:x} guard=+{guards[k]:x}")
    ptr = 0 if k else 0x140
    slices = []
    for j in range(4):
        load, store, count = block[idx+3*j:idx+3*j+3]
        require(load.mnemonic == "lea" and load.op_str.startswith("rax, [rip")
                and store.mnemonic == count.mnemonic == "mov" and store.op_str.endswith(", rax")
                and count.op_str.startswith("qword ptr [rsp") and store.op_str.startswith("qword ptr [rsp")
                and store.operands[0].mem.disp == ptr and count.operands[0].mem.disp == ptr+8, "slice")
        va, n = rip(load), count.operands[1].imm
        slices.append((va, n, read(".rodata", va, n).decode("ascii")))
        ptr += 16
    require([s[2] for s in slices] == ["TaggedTxTypes", name, "type", hex(k)], "Serde tuple")
    tail = block[idx+12].address
    if k:
        call = seq(tail, "mov qword ptr [rsp + 0x40], rbx", "mov rsi, rsp", "mov rdi, r15")
    else:
        call = seq(tail, "mov qword ptr [rsp + 0x180], rbx", "lea rsi, [rsp + 0x140]")
    require(code[call].mnemonic == "call" and code[call].size == 5, "writer call")
    calls.append(call)
    print(f"{arm:x}", *(f"{v:x}/{n}={s}" for v,n,s in slices),
          f"{call:x} {code[call].bytes.hex()} -> {code[call].op_str}")


def check(buf, verbose):
    entries = rows(buf)
    for k, call in enumerate(calls):
        lo, hi, pad, action, row, field, end = lookup(entries, call)
        require(action == 0 and hi == call+5, "cleanup coverage")
        p = seq(pad, "mov rbx, rax")
        if k == 0:
            require(p == 0x22da774, "legacy cleanup")
        else:
            if k == 4:
                p = seq(p, "cmp qword ptr [rsp + 0x1d0], r12", "je 0x22da774")
            p = seq(p, "lea rdi, [rsp + 0x140]")
            require(code[p].op_str == hex(helpers[k]), f"variant {k} cleanup mismatch")
            seq(p, f"call {helpers[k]:#x}", "jmp 0x22da774")
            nested = lookup(entries, p)
            require(nested[3] == 1 and nested[2] == p+7, "nested cleanup")
        if verbose:
            print(f"{lsda+row:x} {buf[row:end].hex()} [{lo:x},{hi:x}) action={action} pad={pad:x}",
                  f"local={helpers[k] or 0:x} shared=22da774")


check(table, True)
print(f"normal 22da5dc and unwind 22da77c -> 23013d0 rsp+2d0 | 22da784 -> PLT 63f0a50 slot {resume:x} _Unwind_Resume")
entries = rows(table)
a, b = [lookup(entries, calls[k])[5] for k in (1, 2)]
table[a:a+2], table[b:b+2] = table[b:b+2], table[a:a+2]
try:
    check(table, False)
except ValueError as error:
    require(str(error) == "variant 1 cleanup mismatch", "unexpected rejection")
    print(f"control swap LSDA fields {lsda+a:x}/{lsda+b:x} rejected: {error}")
else:
    raise ValueError("corrupt mapping accepted")
