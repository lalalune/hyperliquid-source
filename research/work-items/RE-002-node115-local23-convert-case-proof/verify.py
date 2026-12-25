"""Offline RE-002 #3929. Run with Python 3.11+, capstone 5, pyelftools."""
import hashlib
import struct
import tomllib
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")

root = Path("src/node115-l1-block-number-precompile")
vendor = root / "vendor"
lock = {p["name"]: p for p in tomllib.loads((root / "Cargo.lock").read_text())["package"]}
manifest = tomllib.loads((root / "Cargo.toml").read_text())
chain = ["alloy-primitives", "derive_more", "derive_more-impl", "convert_case"]
packages = {}
for name, version in zip(chain, ["1.7.3", "2.1.1", "2.1.1", "0.10.0"]):
    path = manifest["patch"]["crates-io"][name]["path"]
    assert path == f"vendor/{name}-{version}" and lock[name]["version"] == version
    packages[name] = tomllib.loads((root / path / "Cargo.toml").read_text())
    assert packages[name]["package"]["version"] == version
assert manifest["dependencies"][chain[0]]["version"] == "=1.7.3"
for parent, child in zip(chain, chain[1:]):
    assert child in lock[parent]["dependencies"]
impl = packages["derive_more-impl"]
assert impl["lib"]["proc-macro"] and impl["dependencies"]["convert_case"]["optional"]
for f in ("display", "from_str"):
    assert f in packages[chain[0]]["dependencies"]["derive_more"]["features"]
    assert "derive_more-impl/" + f in packages["derive_more"]["features"][f]
    assert "dep:convert_case" in impl["features"][f]
print("independent lock", " -> ".join(n + " " + lock[n]["version"] for n in chain))
print("display/from_str -> proc-macro host dependency")

def source(path, *needles):
    data = (vendor / path).read_bytes()
    assert all(n in data.decode() for n in needles)
    print(path, hashlib.sha256(data).hexdigest())

source("convert_case-0.10.0/src/lib.rs", "StateConverter::new(self).to_case(case)")
source("derive_more-impl-2.1.1/src/utils.rs", "name.to_case(case)", "convert_case::Case::Snake")
source("derive_more-impl-2.1.1/src/fmt/display.rs", "self.fields.is_empty()", "rename_all.convert_case(&ident_str)")
source("derive_more-impl-2.1.1/src/from_str.rs", "ForwardExpansion::try_from(input)", "rename.convert_case(&name)")
bits = "alloy-primitives-1.7.3/src/bits/"
source(bits + "address.rs", "extra_derives: []", "pub struct Address<20>;", "self.to_checksum_buffer(None)")
source(bits + "macros.rs", "derive_more::FromStr", "core::fmt::Debug::fmt(&self.0, f)")
source(bits + "fixed.rs", "fmt::Debug for FixedBytes<N>", "self.fmt_hex::<false>(f, true)")

node = Path("artifacts/node/115/hl-node")
digest = hashlib.sha256(node.read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", digest)
with node.open("rb") as stream:
    elf = ELFFile(stream)
    assert elf["e_machine"] == "EM_X86_64"
    def section(name):
        sec = elf.get_section_by_name(name)
        return sec["sh_addr"], sec.data()
    text_va, text = section(".text")
    ro_va, ro = section(".rodata")
    data_va, data = section(".data.rel.ro")
    eh_va, eh = section(".eh_frame")
    rel = {a: d for a, k, d in struct.iter_unpack("<QQq", section(".rela.dyn")[1]) if k == 8}

md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True

def body(fde, start, size):
    # These FDEs use the common PC-relative signed four-byte encoding.
    length, cie, delta, span = struct.unpack_from("<IIiI", eh, fde - eh_va)
    assert length >= 12 and fde + 4 - cie == 0xca6ed8
    assert (fde + 8 + delta, span) == (start, size)
    raw = text[start-text_va:start-text_va+size]
    ins = {i.address-start: i for i in md.disasm(raw, start)}
    assert sum(i.size for i in ins.values()) == size
    print(f"fde={fde:#x} va={start:#x} size={size} sha256={hashlib.sha256(raw).hexdigest()}")
    return ins

def rip(i):
    m = i.operands[-1].mem
    assert i.reg_name(m.base) == "rip"
    return i.address + i.size + m.disp

def table(base):
    drop, size, align = struct.unpack_from("<QQQ", data, base-data_va)
    assert drop == 0  # unrelocated word only
    return size, align, rel[base+24]

def check(ins, offset, expected):
    i = ins[offset]
    assert i.mnemonic + " " + i.op_str == expected

assert rel[0x64dfad0] == 0x167d950 and table(0x6407988) == (16, 8, 0x1687260)
field = body(0xcc2ba4, 0x167d950, 390)
for off, op in [(0x37, "mov qword ptr [rbp - 0x40], rcx"), (0x3b, "mov qword ptr [rbp - 0x38], r8"),
                (0xae, "mov rdi, qword ptr [rbp - 0x40]"), (0xb5, "mov rax, qword ptr [rbp - 0x38]"),
                (0xb9, "call qword ptr [rax + 0x18]")]:
    check(field, off, op)
adapter = body(0xcc3700, 0x1687260, 16)
for off, op in zip(adapter, ["mov rax, qword ptr [rdi]", "mov rcx, qword ptr [rdi + 8]",
                             "mov rcx, qword ptr [rcx + 0x18]", "mov rdi, rax", "jmp rcx"]):
    check(adapter, off, op)
print("field GOT 0x64dfad0 -> 0x167d950 -> [0x6407988+24] -> 0x1687260 -> pair.vtable[+24]")

names = "caller scheme value init_code gas_limit reservoir cached_address cached_init_code_hash".split()
layouts = [(20,1), (40,8), (32,8), (32,8), (8,8), (8,8), (21,1), (8,8)]
offsets = [120, 0, 72, 40, 104, 112, 140, 161]

def fields(ins):
    # Straight-line argument construction through the last field call.
    # Track only record offsets, stack pairs, literal pointers and dispatch.
    regs, stack, rows = {}, {}, []
    for off, i in ins.items():
        ops = i.operands
        if i.mnemonic == "call":
            label = regs["rsi"]
            name = ro[label-ro_va:label-ro_va+regs["edx"]].decode("ascii")
            if off == 0xf4:
                assert name == "CreateInputs"
            else:
                assert i.op_str == "r13" and regs["r13"] == 0x167d950 and regs["r8"] == 0x6407988
                kind, pos = regs["rcx"]
                assert kind == "stack"
                ptr, vt = stack[pos], stack[pos+8]
                if ptr[0] == "stack":
                    ptr = stack[ptr[1]]
                assert ptr[0] == "record"
                rows.append((i.address, label, name, ptr[1], vt, *table(vt)))
            for r in "rax rdi rsi edx rdx rcx r8 r9 r10".split():
                regs.pop(r, None)
            if len(rows) == 8:
                return rows
        elif i.mnemonic in ("lea", "mov"):
            dst, src = ops
            val = None
            if src.type == X86_OP_REG:
                val = regs.get(i.reg_name(src.reg))
            elif src.type == X86_OP_IMM:
                val = src.imm
            elif src.type == X86_OP_MEM:
                base = i.reg_name(src.mem.base)
                if base == "rip":
                    val = rip(i) if i.mnemonic == "lea" else rel[rip(i)]
                elif i.mnemonic == "lea":
                    kind = "stack" if base == "rsp" else "record"
                    assert base == "rsp" or (base == "rax" and regs[base] == ("record", 0))
                    val = (kind, src.mem.disp)
                elif off == 0x17:
                    check(ins, 0x14, "mov rax, qword ptr [rdi]")
                    check(ins, off, "mov rax, qword ptr [rax]")
                    val = ("record", 0)
            if dst.type == X86_OP_REG:
                regs[i.reg_name(dst.reg)] = val
            elif i.reg_name(dst.mem.base) == "rsp":
                stack[dst.mem.disp] = val
    raise ValueError("incomplete fields")

for fde, start, cell_fde, cell_va in [(0xd8741c, 0x2c7c090, 0xd78cf0, 0x2a027f0),
                                      (0xe5480c, 0x3c4c820, 0xea5be4, 0x43c6410)]:
    ins = body(fde, start, 580)
    rows = fields(ins)
    for j, (call, label, name, pos, vt, size, align, method) in enumerate(rows):
        assert (name, pos, (size, align)) == (names[j], offsets[j], layouts[j])
        print(f"{call:#x} {label:#x} {name} +{pos:#x} vt={vt:#x} {size}/{align} -> {method:#x}")
    drops = [rel.get(row[4], 0) for row in rows]
    assert drops == [0, 0, 0, (0x2c9aa90 if start == 0x2c7c090 else 0x3d0d260), 0, 0, 0, 0]
    print(f"init_code drop slot={rows[3][4]:#x} -> {drops[3]:#x}")
    assert rows[0][-1] == 0x1450870 and rows[6][-1] == cell_va
    cell = body(cell_fde, cell_va, 522)
    p = rip(cell[0x1c]) - ro_va
    assert ro[p:p+8] == b"OnceCell"
    for off, op in [(0xe, "mov r14, rdi"), (0x30, "cmp byte ptr [r14], 1"),
                    (0x34, f"jne {cell_va+0x76:#x}"), (0x3c, "inc r14"),
                    (0x5f, "mov rdi, r14"), (0x129, "mov rdi, r14")]:
        check(cell, off, op)
    for off in (0x65, 0x12c):
        assert cell[off].mnemonic == "call" and rip(cell[off]) == 0x64dfba8
        assert rel[0x64dfba8] == rows[0][-1]
    print(f"OnceCell tag=1 payload=+0x8d calls={cell_va+0x65:#x},{cell_va+0x12c:#x} GOT=0x64dfba8")
    # Change only the LEA displacement, preserving a real, valid second table.
    lea = ins[0x46]
    damaged = bytearray(lea.bytes)
    struct.pack_into("<i", damaged, lea.disp_offset, rows[6][4]-lea.address-lea.size)
    changed = fields({**ins, 0x46: next(md.disasm(bytes(damaged), lea.address))})
    assert changed[1:] == rows[1:] and changed[0][:4] == rows[0][:4]
    assert changed[0][5:7] == (21, 1) and changed[0][-1] == cell_va
    assert changed[0][5:7] != layouts[0] and changed[0][-1] != rel[0x64dfba8]
    print(f"control {lea.address:#x} caller -> cached_address rejected by layout and method")

stub = body(0xcaa2d8, 0x1450870, 10)
check(stub, 0, "mov edx, 1")
check(stub, 5, "jmp 0x144fb50")
fmt = body(0xcaa160, 0x144fb50, 730)
check(fmt, 0x2a, "mov word ptr [rsp + 0xe], 0x7830")
alphabet = rip(fmt[0x57])
assert ro[alphabet-ro_va:alphabet-ro_va+16] == b"0123456789abcdef"
print(f"edx=1 -> 0x144fb50 prefix=0x alphabet={alphabet:#x} 0123456789abcdef")
