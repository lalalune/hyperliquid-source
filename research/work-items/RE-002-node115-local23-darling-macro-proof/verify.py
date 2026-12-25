"""RE-002 #3929. Static RPC Signed hash borrow and initializer bindings."""
from hashlib import sha256
from pathlib import Path
import re
import struct
import capstone as cs
from elftools.elf.elffile import ELFFile


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


vendor = Path("src/node115-db/vendor")
sources = sha256()


def read(path, *markers):
    raw = (vendor / path).read_bytes()
    sources.update(sha256(raw).digest())
    text = raw.decode()
    for marker in markers:
        check(marker in text, path + " missing " + marker)
    return text


entries = []
for version in ("0.23.0", "0.24.1"):
    macro = f"darling_macro-{version}/"
    read(macro + "Cargo.toml", 'name = "darling_macro"', f'version = "{version}"',
         'license = "MIT"', 'proc-macro = true', f'[dependencies.darling_core]\nversion = "={version}"')
    entries.append(read(macro + "src/lib.rs", *(
        f"derive::{name}(&parse_macro_input!(input)).into()"
        for name in ("from_derive_input", "from_variant", "from_meta"))))
    read(f"darling-{version}/Cargo.toml", f'[dependencies.darling_macro]\nversion = "={version}"')
    read(f"darling-{version}/src/lib.rs", "pub use darling_macro::*")
check(entries[0] == entries[1], "different entry points")
tx = "alloy-tx-macros-2.6.1/"
read(tx + "Cargo.toml", '[dependencies.darling]\nversion = "0.23"')
read(tx + "src/lib.rs", "EnvelopeArgs::from_derive_input(&input)")
read(tx + "src/parse.rs", "Debug, FromDeriveInput", "Debug, FromVariant", "Clone, FromMeta",
     '#[darling(flatten)]', '#[darling(rename = "ty")]', 'Typed(u8)', 'format!("0x{tx_type_hex}")')
read(tx + "src/serde.rs", "kind.serde_tag_and_aliases()", "serde(rename = #rename", "TaggedTxTypesRef")
cons = "alloy-consensus-2.1.1/src/"
enum = read(cons + "transaction/envelope.rs", "Clone, Debug, TransactionEnvelope")
names = dict(re.findall(r'#\[envelope\(ty = (\d)\)\]\s+(\w+)\(Signed<', enum))
read(cons + "signed.rs", "hash: OnceLock<B256>", "hash: Cow::Borrowed(self.hash())",
     "self.hash.get_or_init(")
check(sources.hexdigest() == "fe7b925ede8b3655a736de9352e6f085fa0f6ffb8f602dad8eb4d79f12b65e7e", "vendor sources")
print("vendor ordered SHA256 of binary digests", sources.hexdigest())
print("darling_macro 0.23.0 = 0.24.1 entry source", sha256(entries[0].encode()).hexdigest())

path = Path("artifacts/node/115/hl-node")
data = path.read_bytes()
digest = sha256(data).hexdigest()
check(digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", "target")
print("RE-002 #3929 node #115", digest)
with path.open("rb") as stream:
    elf = ELFFile(stream)
    check(elf["e_machine"] == "EM_X86_64", "machine")
    for name, delta in ((".text", 4096), (".rodata", 0)):
        sec = elf.get_section_by_name(name)
        check(sec["sh_addr"] - sec["sh_offset"] == delta, name)
    rel = {p: d for p, t, d in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
           if t == 8}

md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def decode(start, end):
    block = list(md.disasm(data[start-4096:end-4096], start))
    check(block[-1].address + block[-1].size == end, hex(start))
    return block


def seq(block, *expected):
    for op, want in zip(block, expected):
        check((op.mnemonic + " " + op.op_str).strip() == want, f"{op.address:x} expected {want}")
    check(len(block) >= len(expected), "short sequence")


def rip(op):
    check(op.operands[-1].mem.base == cs.x86.X86_REG_RIP, "rip")
    return op.address + op.size + op.disp


def slot(table, n):
    return table + struct.unpack_from("<i", data, table + 4*n)[0]


def helper(addr):
    code = decode(addr, addr+0x49)
    seq(code, "mov eax, dword ptr [rdi + 0x20]", "test eax, eax", f"jne {addr+8:#x}", "ret")
    check(rip(code[-6]) == 0x642d4e8 and rip(code[-3]) == 0x64df9f0, "Once helper")
    check(code[-7].op_str.startswith("rcx, [rip") and code[-3].mnemonic == "call", "Once dispatch")
    vt = rip(code[-7])
    return vt, rel[vt+24], rel[vt+32]


loc = rel[0x642d4e8]
check(data[loc:loc+76].endswith(b"library/std/src/sync/once.rs"), "Once location")
print(f"Once location {loc:x} slot 64df9f0 -> {rel[0x64df9f0]:x}")
seq(decode(0x299df3c, 0x299df41), "call 0x22d9da0")
seq(decode(0x22d9dbf, 0x22d9dc4), "call 0x22b32a0")
seq(decode(0x2595df2, 0x2595dfb), "cmp byte ptr [rbx], 0", "jne 0x2595dfd", "mov rbx, qword ptr [rbx + 8]")
seq(decode(0x2595d92, 0x2595d95), "mov rbx, rcx")
seq(decode(0x2595e00, 0x2595e06), "mov rdi, rbx", "mov rsi, r14")
seq(decode(0x2595e0f, 0x2595e14), "jmp 0x298c550")
check(rip(decode(0x22da794, 0x22da79b)[0]) == 0x5e9620, "accessor table")
check(rip(decode(0x22da035, 0x22da03c)[0]) == 0x5e960c, "writer table")


def borrow(store, offset):
    seq([store], f"mov qword ptr [rsp + {0x148+offset:#x}], r14")


for ty, (site, end) in enumerate(((0x22da4e5, 0x298a361), (0x22da2a3, 0x2989abe),
                                  (0x22da3df, 0x2989fed), (0x22da1aa, 0x2989877)), 1):
    arm = slot(0x5e960c, ty)
    code = decode(arm, site+5)
    check(code[-1].mnemonic == "call" and code[-1].address == site, "writer call")
    labels = [rip(i) for i in code if i.op_str.startswith("rax, [rip")]
    expect = ["TaggedTxTypes", names[str(ty)], "type", hex(ty)]
    check(len(labels) == 4 and all(data[p:p+len(s)] == s.encode() for p, s in zip(labels, expect)), "tag")
    seq(code[-3:], "mov rsi, rsp", "mov rdi, r15", f"call {code[-1].operands[0].imm:#x}")
    writer = code[-1].operands[0].imm
    body = decode(writer, end)
    for n, op in enumerate(body):
        if op.mnemonic == "pop" and op.op_str == "rbx":
            seq(body[n:], "pop rbx", "pop r14", "ret")
    writes = [op for op in body if op.mnemonic != "pop" and cs.x86.X86_REG_RBX in op.regs_access()[1]]
    offset = body[-6].operands[1].imm
    seq(writes, "mov rbx, rdi", f"add rbx, {offset:#x}")
    check(body[-4].mnemonic == "lea" and body[-4].op_str.startswith("rsi, [rip"), "hash key register")
    check(len(writes) == 2 and rip(body[-4]) == 0x459eb4 and data[0x459eb4:0x459eb8] == b"hash", "key")
    seq(body[-3:], "mov edx, 4", "mov rcx, rbx", "call 0x2595d80")
    j = next(n for n, op in enumerate(code) if op.op_str.startswith("r14, [rsp"))
    cell = code[j].disp
    seq(code[j:], f"lea r14, [rsp + {cell:#x}]", f"mov eax, dword ptr [rsp + {cell+32:#x}]", "test eax, eax")
    branch = code[j+3]
    slow = branch.operands[0].imm
    seq([branch], f"jne {slow:#x}")
    extra = ty == 3
    cold = decode(slow, slow + (21 if extra else 13))
    if extra:
        seq(code, "lea rax, [rsp + 0x2d0]", "mov qword ptr [rsp + 8], rax", "mov qword ptr [rsp], 3")
        seq(cold, "lea rsi, [rsp + 0x2d0]")
    else:
        seq(code[1:], "lea rsi, [rsp + 0x2e0]")
    init = cold[-2].operands[0].imm
    seq(cold[-3:], "mov rdi, r14", f"call {init:#x}", f"jmp {code[j+4].address:#x}")
    vt, a, b = helper(init)
    seq(code[j+5:], "lea r15, [rsp + 0x140]", "mov rsi, rsp", f"mov edx, {offset:#x}", "mov rdi, r15")
    check(rip(code[j+9]) == 0x64df508, "copy")
    seq(code[j+12:], f"mov byte ptr [rsp + {0x140+offset:#x}], 0")
    store = code[j+13]
    borrow(store, offset)
    other = slot(0x5e9620, ty)
    ref = decode(other, other + (0x2d if ty == 1 else 0x29))
    other_cell = ref[0].disp
    other_init = ref[-4].operands[0].imm
    seq(ref, f"lea rax, [rdi + {other_cell:#x}]", f"mov ecx, dword ptr [rdi + {other_cell+32:#x}]")
    seq(ref[-7:], "lea rsi, [rdi + 0x10]", f"add rdi, {other_cell:#x}", "mov rbx, rax", f"call {other_init:#x}")
    check((cell-0x2d0-other_cell, init == other_init) == ((0x40, False) if extra else (0, True)), "accessor")
    print(f"{names[str(ty)]} {hex(ty)} arm={arm:x} cell=+{cell-0x2d0:x} state=+{cell+32-0x2d0:x} "
          f"cold={cold[-2].address:x}->{init:x} vt={vt:x} rel+18/+20={a:x}/{b:x}")
    print(f"  {store.address:x} {store.bytes.hex()} writer={writer:x} hash=+{offset:x} call={body[-1].address:x} "
          f"accessor={other:x} +{other_cell:x} {other_init:x} vt={helper(other_init)[0]:x}")
    damaged = bytearray(store.bytes)
    damaged[store.disp_offset] ^= 8
    try:
        borrow(next(md.disasm(bytes(damaged), store.address)), offset)
    except ValueError:
        print(f"  rejected {damaged.hex()} pointer displaced by eight")
    else:
        raise ValueError("bad borrow accepted")
