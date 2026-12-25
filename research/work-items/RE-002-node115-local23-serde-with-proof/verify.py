"""Static #115 authorization address writer checks. Run from repository root."""
import hashlib
import struct
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_REG_RIP


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(data):
    return hashlib.sha256(data).hexdigest()


elf = Path("artifacts/node/115/hl-node").read_bytes()
target = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
require(digest(elf) == target, "node digest")
print("RE-002 #3929 node115", target)
vendor = Path("src/node115-db/vendor")
sw = vendor / "serde_with-3.25.0"


def source(path, *tokens):
    data = path.read_bytes()
    require(all(t in data.decode() for t in tokens), str(path))
    print(path.relative_to(vendor), digest(data))


source(sw / "Cargo.toml", 'name = "serde_with"', 'version = "3.25.0"')
source(sw / "src/ser/mod.rs", "T::serialize_as(value, serializer)")
source(sw / "src/hex.rs", "serializer.serialize_str(&::hex::encode(source))",
       "serializer.serialize_str(&::hex::encode_upper(source))",
       'json!("48656c6c6f20576f726c6421")', 'json!("48656C6C6F20576F726C6421")')
source(vendor / "alloy-primitives-1.7.3/src/bits/serde.rs",
       "hex::Buffer::<N, true>::new()", "serializer.serialize_str(buf.format(&self.0))")
source(vendor / "alloy-eip7702-0.6.4/Cargo.toml",
       'serde-bincode-compat = ["serde_with"]', '[dependencies.serde_with]')
source(vendor / "alloy-eip7702-0.6.4/src/auth_list.rs",
       'pub address: Address', 'feature = "serde-bincode-compat"',
       "impl SerializeAs<super::SignedAuthorization>", "inner: Cow<'a, Authorization>",
       "SignedAuthorization::from(source).serialize(serializer)")

md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
# Pinned ELF .eh_frame and .rodata have VA == file offset. .text has +0x1000.
cie = 0xca6ed8
require(elf[cie+8:cie+17] == b'\x01zR\0\x01\x78\x10\x01\x1b', "pcrel sdata4")


def body(fde, entry, size):
    back, delta, length = struct.unpack_from("<IiI", elf, fde+4)
    require((fde+4-back, fde+8+delta, length) == (cie, entry, size), "FDE")
    raw = elf[entry-4096:entry-4096+size]
    print(f"fde={fde:#x} va={entry:#x} size={size} sha256={digest(raw)}")
    return raw


def decode(raw, entry):
    ins = {i.address-entry: i for i in md.disasm(raw, entry)}
    require(sum(i.size for i in ins.values()) == len(raw), "decode")
    return ins


def op(i):
    return i.mnemonic + " " + i.op_str


def direct(i, dest):
    require(i.bytes[0] == 0xe8 and i.operands[0].imm == dest, "call target")
    print(f"{i.address:#x} {i.bytes.hex()} -> {dest:#x}")


def rip(i):
    require(i.operands[-1].mem.base == X86_REG_RIP, "rip")
    return i.address + i.size + i.disp


outer = decode(body(0xef0610, 0x46672e0, 958), 0x46672e0)
require(op(outer[0x9c]) == "shl r12, 7" and op(outer[0x194]) == "mov rdi, r14"
        and outer[0x1ad].mnemonic == "sub" and outer[0x1ad].reg_name(
            outer[0x1ad].operands[0].reg) == "r14" and outer[0x1ad].operands[1].imm == -128
        and op(outer[0x1bd]) == "jne 0x4667390", "128-byte loop")
direct(outer[0x19f], 0x44f2b90)


def caller(fde, start, size, site, dest):
    ins = decode(body(fde, start, size), start)
    keys = []
    for off, i in ins.items():
        if i.mnemonic == "lea" and i.op_str.startswith("rsi, [rip"):
            addr = rip(i)
            n = ins[off+10]
            require(n.mnemonic == "mov" and n.op_str.startswith("edx, "), "key length")
            keys.append(elf[addr:addr+n.operands[1].imm])
    require(keys == b"chainId address nonce yParity r s".split(), "wire keys")
    require(op(ins[0x19]) == "mov rbx, rdi" and
            op(ins[site-0x35]) == "lea rdi, [rbx + 0x68]" and
            op(ins[site-3]) == "mov rsi, r14", "field ABI")
    key_call = ins[site-0x44]
    require(key_call.bytes[0] == 0xe8 and op(ins[site-0x3f]) == "cmp byte ptr [rsp], 1"
            and ins[site-0x3b].mnemonic == "je"
            and all("rdi" not in op(i) and i.mnemonic != "call"
                    for off, i in ins.items() if site-0x35 < off < site), "address path")
    print("keys", b" ".join(keys).decode(), f"address@{rip(ins[site-0x53]):#x}",
          ins[site-0x35].bytes.hex())
    direct(ins[site], dest)


def scalar(raw, start):
    ins = decode(raw, start)
    require(op(ins[0x20]) == "mov word ptr [rsp + 0xe], 0x7830", "prefix")
    table = rip(ins[0x4d])
    require(elf[table:table+16] == b"0123456789abcdef", "alphabet")
    seq = iter(i for off, i in ins.items() if 0x45 <= off < 0x27b)
    for k in range(20):
        load = next(seq)
        require(op(load).startswith("movzx ecx, byte ptr [rdi") and load.disp == k, "input")
        require([op(next(seq)), op(next(seq))] == ["mov edx, ecx", "and edx, 0xf"], "low")
        if k == 0:
            require(next(seq).address == start+0x4d and ins[0x4d].op_str.startswith("rax, "), "table")
        reg, byte = ("ecx", "cl") if k < 19 else ("eax", "al")
        expected = ["movzx edx, byte ptr [rdx + rax]", "shr ecx, 4",
                    f"movzx {reg}, byte ptr [rcx + rax]",
                    f"mov byte ptr [rsp + {16+2*k:#x}], {byte}",
                    f"mov byte ptr [rsp + {17+2*k:#x}], dl"]
        require([op(next(seq)) for _ in expected] == expected, "nibble stores")
    require(next(seq, None) is None and op(ins[0x27b]) == f"jmp {start+0x2a3:#x}", "join")
    require(op(ins[0x2b3]) == op(ins[0x2dd]) == "mov byte ptr [rax + rsi], 0x22"
            and op(ins[0x2be]) == "lea rsi, [rsp + 0xe]"
            and op(ins[0x2c3]) == "mov edx, 0x2a", "quoted span")
    print(f"digits@{table:#x} input=0..19 prefix={ins[0x20].bytes.hex()}",
          f"length={ins[0x2c3].bytes.hex()} sink={ins[0x2cb].operands[0].imm:#x}")
    fields = []
    for off, i in ins.items():
        if i.bytes[0] == 0xe8:
            fields.append(off+i.imm_offset)
        elif "[rip" in i.op_str:
            fields.append(off+i.disp_offset)
    return fields


a, b = 0x3d40320, 0x4e2dcf0
caller(0xec5808, 0x44f2b90, 731, 0x109, a)
caller(0xfd4140, 0x5b647e0, 752, 0x106, b)
x = body(0xe5d89c, a, 814)
y = body(0xf2b1f8, b, 814)
fields = scalar(x, a)
require(fields == scalar(y, b) and len(fields) == 7, "reference layout")
mask = {f+j for f in fields for j in range(4)}
diff = {i for i in range(len(x)) if x[i] != y[i]}
require(diff <= mask, "peer mismatch")
print("disp32 offsets", *map(hex, fields))
print("peer raw equal", len(x)-len(diff), "of", len(x), "unmasked equal", len(x)-len(mask))
for pos, reason in [(0x26, "prefix"), (0x27a, "nibble stores"), (0x2c4, "quoted span")]:
    bad = bytearray(x)
    bad[pos] ^= 1
    try:
        scalar(bytes(bad), a)
    except ValueError as exc:
        require(str(exc) == reason, "wrong rejection")
        print(f"reject {a+pos:#x} {x[pos]:02x}->{bad[pos]:02x}", reason)
    else:
        raise RuntimeError("accepted corruption")
