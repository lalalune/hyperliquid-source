"""RE-002 #3929. Read-only ELF and vendored source checks."""
from hashlib import sha256
from pathlib import Path
from struct import iter_unpack, unpack_from

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_REG_RIP, X86_OP_MEM
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("run without -O")

def digest(data):
    return sha256(data).hexdigest()

vendor = Path("src/node115-db/vendor")
def source(path, *tokens):
    data = (vendor / path).read_bytes()
    print(path, digest(data))
    value = data.decode()
    for token in tokens:
        assert token in value, token
    return value

source("serde_with_macros-3.25.0/Cargo.toml", "proc-macro = true")
source("serde_with_macros-3.25.0/src/lib.rs", "#serde_with_crate_path::As::<#replacement_type>",
       "parse_quote!(#[serde(with = #attr_inner_tokens)])")
source("serde_with-3.25.0/src/ser/mod.rs", "T::serialize_as(value, serializer)")
source("alloy-eip7702-0.6.4/Cargo.toml", 'serde-bincode-compat = ["serde_with"]', 'features = ["macros"]')
auth = source("alloy-eip7702-0.6.4/src/auth_list.rs",
              '#[serde_as(as = "serde_bincode_compat::SignedAuthorization")]',
              "SignedAuthorization::from(source).serialize(serializer)")
fields = auth.split("pub struct SignedAuthorization<'a> {")[1].split("}")[0]
assert fields.split() == """inner: Cow<'a, Authorization>,
    #[serde(rename = "yParity")] y_parity: U8, r: U256, s: U256,""".split()
source("alloy-primitives-1.7.3/src/bits/serde.rs", "hex::Buffer::<N, true>::new()",
       "serializer.serialize_str(buf.format(&self.0))")

with open("artifacts/node/115/hl-node", "rb") as f:
    target = digest(f.read())
    assert target == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
    print("node115", target)
    elf = ELFFile(f)
    assert elf["e_machine"] == "EM_X86_64" and elf.little_endian
    def section(name):
        s = elf.get_section_by_name(name)
        return s["sh_addr"], s.data()
    text, code = section(".text")
    ro, data = section(".rodata")
    eh, frame = section(".eh_frame")
    slots = {a: v for a, t, v in iter_unpack("<QQq", section(".rela.dyn")[1]) if t == 8}

md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
assert eh == 0xca6ed8 and frame[:17].hex() == "1400000000000000017a5200017810011b"
ins = {}
def body(fde, start, size):
    _, back, delta, length = unpack_from("<IIiI", frame, fde-eh)
    assert fde+4-back == eh and fde+8+delta == start and length == size
    raw = code[start-text:start-text+size]
    seq = list(md.disasm(raw, start))
    assert sum(i.size for i in seq) == size
    ins.update((i.address, i) for i in seq)
    print(f"fde={fde:x} va={start:x} size={size} raw={digest(raw)}")
    return seq

def check(at, expected):
    i = ins[at]
    assert i.mnemonic + " " + i.op_str == expected, (hex(at), i.op_str)
    print(f"{at:x} {i.bytes.hex()} {expected}")

def rip(i):
    return i.address + i.size + i.disp

def key(at, name):
    i = ins[at]
    assert i.mnemonic == "lea" and i.op_str.startswith("rsi, [rip")
    a = rip(i)
    assert ro <= a and data[a-ro:a-ro+len(name)] == name.encode()
    print(f"{at:x} -> {a:x} {name}")

body(0xec5ce0, 0x44f4940, 55)
body(0xef0610, 0x46672e0, 958)
body(0xec5808, 0x44f2b90, 731)
for at, name in [(0x44f4948,"authorizationList"), (0x44f2be1,"chainId"),
                 (0x44f2c46,"address"), (0x44f2cac,"nonce"), (0x44f2d20,"yParity"),
                 (0x44f2d43,"r"), (0x44f2d66,"s")]:
    key(at, name)
for at, op in [
    (0x44f4945,"mov rcx, rsi"), (0x44f494f,"mov edx, 0x11"), (0x44f4954,"jmp 0x46672e0"),
    (0x46672ee,"mov r15, rcx"), (0x4667306,"mov r14, qword ptr [r15 + 8]"),
    (0x466730a,"mov r12, qword ptr [r15 + 0x10]"), (0x466737c,"shl r12, 7"),
    (0x4667380,"add r12, r14"), (0x4667383,"mov qword ptr [rsp + 0x10], r12"),
    (0x4667474,"mov rdi, r14"), (0x466747f,"call 0x44f2b90"), (0x466748d,"sub r14, -0x80"),
    (0x4667498,"cmp r14, qword ptr [rsp + 0x10]"), (0x466749d,"jne 0x4667390"),
    (0x44f2ba9,"mov rbx, rdi"), (0x44f2c2d,"mov rdi, rbx"), (0x44f2c50,"mov edx, 7"),
    (0x44f2c64,"lea rdi, [rbx + 0x68]"), (0x44f2c99,"call 0x3d40320"),
    (0x44f2cf8,"mov rax, qword ptr [rbx + 0x60]"), (0x44f2d1c,"lea rcx, [rbx + 0x7c]"),
    (0x44f2d3f,"lea rcx, [rbx + 0x20]"), (0x44f2d62,"add rbx, 0x40")]:
    check(at, op)

# Compare only after resolving each external operand to the same VA or
# to an explicitly paired body. Local branches must already match raw.
pairs = [(0x3d40320,0xe5d89c,0x4e2dcf0,0xf2b1f8,814),
         (0x47358a0,0xefc3e4,0x4ef75a0,0xf351b0,319),
         (0x46708b0,0xef15ec,0x50a3510,0xf4e658,552),
         (0x43bd910,0xea5250,0x5963a10,0xfbb4b0,142),
         (0x43bd550,0xea513c,0x5963650,0xfbb39c,233)]
peer = {a:b for a,_,b,_,_ in pairs}
def compare(left, right):
    assert len(left) == len(right)
    refs = []
    for i,j in zip(left,right):
        assert i.size == j.size
        if any(op.mem.base == X86_REG_RIP for op in i.operands if op.type == X86_OP_MEM):
            # Capstone 5 reports disp_size=2 on 66-prefixed MOVDQA.
            off, width = i.disp_offset, 4
            for inst in (i, j):
                assert off + 4 == inst.size
                assert unpack_from("<i", inst.bytes, off)[0] == inst.disp
            x,y = rip(i),rip(j)
            assert x == y
        elif i.mnemonic == "call":
            off, width = i.imm_offset, i.imm_size
            x,y = i.operands[0].imm,j.operands[0].imm
            assert peer[x] == y, (x, y)
        else:
            assert i.bytes == j.bytes
            continue
        assert width == 4 and i.bytes[:off] == j.bytes[:off] and i.bytes[off+4:] == j.bytes[off+4:]
        refs.append(f"{i.address:x}/{j.address:x}->{x:x}/{y:x}")
    print("refs", *refs)
    return len(refs)

total = 0
for a,fa,b,fb,n in pairs:
    left,right = body(fa,a,n),body(fb,b,n)
    total += compare(left,right)
assert total == 28
for slot, expected in [(0x64dfa60,0x6500098),(0x64dfa68,0x5cadd50)]:
    assert slots[slot] == expected
    print(f"RELATIVE {slot:x}->{slots[slot]:x}")
assert rip(ins[0x3d40347]) == 0x64dfa60 and rip(ins[0x3d405a0]) == 0x64dfa68
table = rip(ins[0x3d4036d])
assert data[table-ro:table-ro+16] == b"0123456789abcdef"
for at, op in [(0x3d40340,"mov word ptr [rsp + 0xe], 0x7830"),
               (0x3d405b9,"mov esi, 0x14"), (0x3d405be,"call 0x47358a0"),
               (0x3d405de,"lea rsi, [rsp + 0xe]"), (0x3d405e3,"mov edx, 0x2a"),
               (0x3d405eb,"call 0x46708b0")]:
    check(at, op)
loads = [i.operands[1].mem.disp for a,i in ins.items() if 0x3d40365 <= a < 0x3d4059b
         and i.mnemonic == "movzx" and "byte ptr [rdi" in i.op_str]
assert loads == list(range(20))
def boundary(field):
    return field.disp + len(loads) == ins[0x44f2d1c].disp
field = ins[0x44f2c64]
assert boundary(field)
bad = bytearray(field.bytes)
bad[field.disp_offset] += 1
changed = next(md.disasm(bytes(bad), field.address))
assert changed.mnemonic == "lea" and not boundary(changed)
print(f"scalar={loads[0]}..{loads[-1]} table={table:x} address=[104,124) parity=124")
print(f"control {field.bytes.hex()}->{bad.hex()} end={changed.disp+len(loads)} rejected")
# Retarget a real call to another valid peer entry without changing its opcode.
i = ins[0x4e2df8e]
wrong = 0x50a3510
altered = bytes(i.bytes[:1]) + (wrong-i.address-i.size).to_bytes(4, "little", signed=True)
try:
    compare([ins[0x3d405be]], [next(md.disasm(altered, i.address))])
except AssertionError as exc:
    assert exc.args == ((0x47358a0, wrong),)
    print(f"control {i.address:x} {i.bytes.hex()}->{altered.hex()} destination={wrong:x} rejected")
else:
    raise AssertionError("wrong helper accepted")
print("PASS 5 paired bodies 2060 bytes per side 28 resolved operand pairs")
