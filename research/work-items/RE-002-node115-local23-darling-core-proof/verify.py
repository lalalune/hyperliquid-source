"""Static RE-002 #3929 replay. Run from repository root."""
import re
import struct
from hashlib import sha256
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")

vendor = Path("src/node115-db/vendor")
macro = vendor / "alloy-tx-macros-2.6.1"
cons = vendor / "alloy-consensus-2.1.1"
for version in ("0.23.0", "0.24.1"):
    core = vendor / ("darling_core-" + version)
    assert 'license = "MIT"' in (core / "Cargo.toml").read_text()
    assert f'[dependencies.darling_core]\nversion = "={version}"' in (
        vendor / ("darling-" + version) / "Cargo.toml").read_text()
    meta = (core / "src/from_meta.rs").read_text()
    assert "from_meta_num!(u8);" in meta and "base10_parse::<$ty>()" in meta
assert '[dependencies.darling]\nversion = "0.23"' in (macro / "Cargo.toml").read_text()
assert 'EnvelopeArgs::from_derive_input(&input)' in (macro / "src/lib.rs").read_text()
parse = (macro / "src/parse.rs").read_text()
for token in ('#[darling(rename = "ty")]\n    Typed(u8)', 'format!("{ty:x}")',
              'format!("0x{tx_type_hex}")', '#[darling(flatten)]\n    pub kind: VariantKind'):
    assert token in parse
serde = (macro / "src/serde.rs").read_text()
for token in ('kind.serde_tag_and_aliases()', 'serde(rename = #rename', 'serde(tag = "type"',
              'enum TaggedTxTypes ', 'TaggedTxTypesRef::#typed_names(value)'):
    assert token in serde
lock = (cons / "Cargo.lock").read_text().split('name = "alloy-tx-macros"')[1].split('[[package]]')[0]
assert 'version = "2.1.1"' in lock and '"darling 0.23.0"' in lock
source = (cons / "src/transaction/envelope.rs").read_text()
enum = source.split('pub enum EthereumTxEnvelope<Eip4844> {')[1].split('}')[0]
variants = re.findall(r'#\[envelope\(ty = (\d+)\)\]\s+(\w+)\(Signed<', enum)
assert [int(t) for t, _ in variants] == list(range(5))

with open("artifacts/node/115/hl-node", "rb") as f:
    elf = ELFFile(f)
    assert elf["e_machine"] == "EM_X86_64" and elf.little_endian
    loads = [s for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]
    f.seek(0)
    binary = f.read()
digest = sha256(binary).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", digest)


def read(va, n):
    seg, = [s for s in loads if s["p_vaddr"] <= va and va+n <= s["p_vaddr"]+s["p_filesz"]]
    pos = va - seg["p_vaddr"] + seg["p_offset"]
    return binary[pos:pos+n]


def rel(p):
    return p + struct.unpack("<i", read(p, 4))[0]


fde = 0x10ef0f8
cie = fde+4 - struct.unpack("<I", read(fde+4, 4))[0]
assert cie == 0x103d604 and read(cie+8, 11) == b"\x01zPLR\0\x01x\x10\x07\x9b"
assert read(cie+23, 2) == b"\x1b\x1b" and read(fde+16, 1) == b"\x04"
start, size, lsda = rel(fde+8), struct.unpack("<I", read(fde+12, 4))[0], rel(fde+17)
assert (start, size, lsda) == (0x22d9da0, 2543, 0x20bb00)
body = read(start, size)
table = read(lsda, 220)  # header through last call-site record
for label, data, expected in [
    ("body", body, "aef7a6c09320b3c7efe1f40c4069c6ae4b1e48565210657330e37ef4ff09124a"),
    ("lsda-prefix", table, "3d17c199bda19455b8e76f5b606f7de97af2456b966e8de153910858c4db3220"),
]:
    assert sha256(data).hexdigest() == expected
    print(label, len(data), expected)


def decode(data):
    pos = 2

    def uleb():
        nonlocal pos
        value = 0
        for shift in range(0, 35, 7):
            v = data[pos]
            pos += 1
            value |= (v & 127) << shift
            if v < 128:
                return value
        raise ValueError("ULEB overflow")

    assert data[:2] == b"\xff\x9b" and uleb() == 220
    assert data[pos] == 1
    pos += 1
    length = uleb()
    assert pos + length == len(data)
    rows = []
    while pos < len(data):
        a, n = uleb(), uleb()
        field = pos
        pad, action = uleb(), uleb()
        assert a+n <= size and pad < size
        rows.append((start+a, start+a+n, start+pad if pad else 0, action, field))
    return rows


md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
ins = {i.address: i for i in md.disasm(body, start)}
assert sum(i.size for i in ins.values()) == size


def direct(i):
    assert i.mnemonic == "call" and i.operands[0].type == X86_OP_IMM
    return i.operands[0].imm


def rip(i):
    op = i.operands[-1]
    assert op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP
    return i.address + i.size + op.mem.disp


def loads3(addr, reg, base):
    code = md.disasm(read(addr, 64), addr)
    return [i.operands[1].mem.disp - base for i in code
            if i.mnemonic == "mov" and i.operands[1].type == X86_OP_MEM
            and i.reg_name(i.operands[1].mem.base) == reg][:3]


caller = list(md.disasm(read(0x299df35, 12), 0x299df35))
assert caller[1].op_str == "rsi, rsp"
assert caller[0].op_str == "rdi, [rbx + 0x30]" and direct(caller[2]) == start
assert direct(ins[0x22d9dbf]) == 0x22b32a0
jt = 0x5e960c
assert sum(i.mnemonic == "lea" and i.operands[1].mem.base == X86_REG_RIP
           and rip(i) == jt for i in ins.values()) == 5
arms = [jt+d for d in struct.unpack("<5i", read(jt, 20))]
print(f"299df3c -> {start:x} clone=22b32a0 FDE={fde:x} LSDA={lsda:x} rows={len(decode(table))}")


def site(rows, pc):
    row, = [r for r in rows if r[0] <= pc and pc+ins[pc].size <= r[1]]
    return row


def check(data, report=False):
    rows = decode(data)
    fields = []
    for (ty, name), arm in zip(variants, arms):
        block = []
        for pc, i in ins.items():
            if pc >= arm:
                if i.mnemonic == "call" and i.operands[0].type == X86_OP_IMM:
                    break
                block.append(i)
        writer = direct(i)
        strings = []
        for k, x in enumerate(block):
            if x.mnemonic == "lea" and x.operands[1].mem.base == X86_REG_RIP:
                length = block[k+2].operands[1]
                assert length.type == X86_OP_IMM
                strings.append(read(rip(x), length.imm).decode("ascii"))
        assert any(x.op_str == ("rsi, [rsp + 0x140]" if ty == "0" else "rsi, rsp")
                   for x in block[-2:])
        assert strings == ["TaggedTxTypes", name, "type", hex(int(ty))]
        lo, hi, pad, action, field = site(rows, pc)
        fields.append(field)
        assert action == 0 and hi == pc+5 and ins[pad].op_str == "rbx, rax"
        call = next(x for a, x in ins.items() if a >= pad and x.mnemonic == "call")
        helper = direct(call)
        nested = site(rows, call.address)
        assert nested[3] == 1 and rip(ins[nested[2]]) == 0x64df4c0
        detail = ""
        if ty in ("1", "2"):
            assert ins[pad+3].op_str == "rdi, [rsp + 0x140]"
            normal = loads3(hi, "rsp", 0x140)
            unwind = loads3(helper, "rdi", 0)
            if normal != unwind:
                raise ValueError(f"{name} normal={normal} unwind={unwind}")
            assert len(normal) == 3
            detail = " offsets=" + ",".join(f"{x:x}" for x in normal)
        if ty == "4":
            assert ins[pad+3].op_str == "qword ptr [rsp + 0x1d0], r12"
            assert ins[0x22da75a].operands[0].imm == 0x22da774
            assert helper == direct(ins[0x22da1c8])
        if ty == "3":
            inner = next(md.disasm(read(helper+0x31, 5), helper+0x31))
            assert direct(inner) == direct(ins[0x22da40a]) == 0x230fe00
        if ty == "0":
            assert call.address == 0x22da77c and helper == direct(ins[0x22da5dc])
        else:
            jump = ins[call.address+5]
            assert jump.mnemonic == "jmp" and jump.operands[0].imm == 0x22da774
        if report:
            print(f"{strings[-1]} {name} arm={arm:x} call={pc:x}->{writer:x} "
                  f"[{lo:x},{hi:x}) pad={pad:x} first-call={helper:x} nested={nested[2]:x}{detail}")
    return fields


assert ins[0x22da774].op_str == "rdi, [rsp + 0x2d0]"
fields = check(table, True)
assert direct(ins[0x22da77c]) == 0x23013d0 and direct(ins[0x22da784]) == 0x63f0a50
print("common 22da774 rsp+2d0 -> 23013d0 resume=63f0a50")
bad = bytearray(table)
a, b = fields[1:3]
bad[a:a+2], bad[b:b+2] = bad[b:b+2], bad[a:a+2]
try:
    check(bad)
except ValueError as error:
    assert str(error).startswith("Eip2930 normal=")
    print("REJECT swapped LSDA pads", error)
else:
    raise AssertionError("swapped pads accepted")
