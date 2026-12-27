"""RE-002 #3929. Static ELF and byte-origin checks. MIT."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from struct import iter_unpack, unpack_from

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_REG, X86_OP_MEM
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")

node = Path("artifacts/node/115/hl-node").read_bytes()
digest = sha256(node).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-002 #3929 Linux x86-64 #115", digest)
elf = ELFFile(BytesIO(node))
assert elf["e_machine"] == "EM_X86_64"
vendor = Path("src/node115-l1-block-number-precompile/vendor")
impl = "derive_more-impl-2.1.1/"
facade = "derive_more-2.1.1/"
ap = "alloy-primitives-1.7.3/src/"
sol = "alloy-sol-types-1.7.3/src/"


def source(path, *needles):
    raw = (vendor / path).read_bytes()
    s = " ".join(raw.decode().split())
    for needle in needles:
        assert needle in s, (path, needle)
    print(path, sha256(raw).hexdigest())


source(impl+"Cargo.toml", 'name = "derive_more-impl" version = "2.1.1"', 'proc-macro = true')
source(impl+"src/lib.rs", '"index", index, Index', '"deref", deref, Deref')
source(impl+"src/index.rs", 'type Output = #casted_trait::Output;', '#casted_trait::index(&#member, idx)')
source(impl+"src/deref.rs", 'quote! { #field_type }, quote! { &#member }', 'type Target = #target;')
source(facade+"Cargo.toml", '[dependencies.derive_more-impl] version = "=2.1.1"')
source(facade+"src/lib.rs", 'pub use derive_more_impl::Index;', 'pub use derive_more_impl::Deref;')
source(ap+"bits/fixed.rs", 'use derive_more::{Deref, DerefMut, From, Index,',
       'Hash, Deref, DerefMut, From, Index,', '#[repr(transparent)] pub struct FixedBytes', 'pub [u8; N]')
source(ap+"aliases.rs", 'pub type $name = FixedBytes<$N>;', 'B256<32>')
source(sol+"lib.rs", 'pub type Word = alloy_primitives::B256;')
source(sol+"abi/token.rs", 'let mut child = dec.take_indirection()?; let len = child.take_offset()?;')
source(sol+"abi/decoder.rs", 'self.take_word().and_then(utils::as_offset)')
source(sol+"utils.rs", 'word.split_last_chunk::<USIZE_BYTES>()', 'type_check_fail(&word[..], "offset (usize)")')
source(sol+"errors.rs", 'data: hex::encode(data)')

md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
ins = {}


def read(va, size):
    off, = elf.address_offsets(va, size)
    return node[off:off+size]


def frame(fde, start, size, expected):
    # These CIEs use pcrel sdata4 for initial_location.
    delta, length = unpack_from("<iI", read(fde+8, 8))
    assert (fde+8+delta, length) == (start, size)
    raw = read(start, size)
    h = sha256(raw).hexdigest()
    assert h == expected
    decoded = list(md.disasm(raw, start))
    assert sum(i.size for i in decoded) == size
    ins.update((i.address, i) for i in decoded)
    print(f"fde={fde:x} {start:x}..{start+size:x} sha256={h}")


frame(0x121e1dc, 0x38bf120, 4908, "341dbd3df425daaa199da74e1614b6837cda12ad56194b2ebf7c95d9ab6779df")
frame(0xe38f50, 0x392c7a0, 529, "4859475cdecbdd51664ae84ac1ac83fdbf0030efaf81c3b4286fad6fc75212af")
frame(0xe32b64, 0x3897760, 119, "6192a1a64c52cf40f50929bbffa2c27628b24c429b8b9c67ab4315aeff5cc8f8")
frame(0x12b3000, 0x4592620, 372, "d0c18f4ef9d9574448de8ac1e7cac94c06323f4928afc85881da256d4085d05f")
frame(0x1222e40, 0x38f9750, 213, "41d0442f02e007b7efb47f57631f71aaefa21a33c769acbd3b2f0bba8c509046")


def block(start, end):
    while start < end:
        i = ins[start]
        yield i
        start += i.size
    assert start == end


def check(start, end, expected):
    ops = list(block(start, end))
    actual = "; ".join(i.mnemonic+" "+i.op_str for i in ops)
    assert actual == expected, (hex(start), actual)
    print(f"{start:x}", b"".join(i.bytes for i in ops).hex(), actual)


def rip(addr):
    i = ins[addr]
    assert i.reg_name(i.operands[-1].mem.base) == "rip"
    return addr+i.size+i.disp


check(0x38bf1a5, 0x38bf1ad, "mov rdx, qword ptr [rdi + 0x20]; mov rdi, qword ptr [rdi + 0x28]")
check(0x392c7b1, 0x392c7b8, "mov rbx, rdi; mov r12, qword ptr [rsi + 0x10]")
check(0x392c7c1, 0x392c7c8, "mov r14, qword ptr [rsi]; mov r13, qword ptr [rsi + 8]")
check(0x3897760, 0x389778a, "push rbx; mov rbx, rdi; movdqu xmm0, xmmword ptr [rsi]; pxor xmm1, xmm1; "
      "pcmpeqb xmm0, xmm1; movq xmm2, qword ptr [rsi + 0x10]; pcmpeqb xmm2, xmm1; pand xmm2, xmm0; "
      "shufps xmm2, xmm0, 0xe4; psllw xmm2, 7; pmovmskb eax, xmm2")
check(0x38977c6, 0x38977d5, "mov rax, qword ptr [rsi + 0x18]; bswap rax; mov cl, 0xc; mov qword ptr [rbx + 8], rax; mov byte ptr [rbx], cl")
check(0x459263c, 0x4592645, "mov r13, rdx; mov r12, rsi; mov r14, rdi")
check(0x459265c, 0x459265f, "mov r15, rax")
check(0x392c989, 0x392c98e, "jmp 0x392c8ba")
check(0x38bf232, 0x38bf26f, "mov qword ptr [rsp + 0x38], rdx; mov qword ptr [rsp + 0x40], rdi; "
      "mov qword ptr [rsp + 0x48], 0; mov byte ptr [rsp + 0x50], 0; lea rdi, [rsp + 0x80]; "
      "lea rsi, [rsp + 0x38]; call 0x392c7a0; movzx r9d, byte ptr [rsp + 0x80]; cmp r9b, 0xc; jne 0x38bf376")
check(0x392c7f4, 0x392c812, "add r12, r14; mov qword ptr [r15 + 0x10], rbp; lea rdi, [rsp + 0x10]; "
      "mov rsi, r12; call 0x3897760; movzx ecx, byte ptr [rsp + 0x10]; cmp cl, 0xc; jne 0x392c828")
check(0x392c8cc, 0x392c8d6, "mov r15, qword ptr [rsp + 0x18]; sub r13, r15; jae 0x392c8dc")
check(0x392c8f5, 0x392c8f8, "add r14, r15")
check(0x392c907, 0x392c922, "lea rdi, [rsp + 0x10]; mov rsi, r14; call 0x3897760; "
      "movzx eax, byte ptr [rsp + 0x10]; mov r15, qword ptr [rsp + 0x18]; cmp al, 0xc; jne 0x392c948")
assert all(i.reg_name(op.reg) != "rsi" for i in block(0x3897760, 0x389779a)
           for op in i.operands[:1] if op.type == X86_OP_REG)
check(0x389778a, 0x389779f, "cmp eax, 0xffff; je 0x38977c6; lea rdi, [rbx + 0x20]; mov edx, 0x20; call 0x4592620")
check(0x38977a6, 0x38977c4, "mov qword ptr [rbx + 0x10], rax; mov qword ptr [rbx + 0x18], 0xe; "
      "movabs rax, 0x8000000000000000; xor ecx, ecx; mov qword ptr [rbx + 8], rax; mov byte ptr [rbx], cl")
assert read(rip(0x389779f), 14) == b"offset (usize)"
assert read(rip(0x45926c8), 16) == b"0123456789abcdef"
check(0x4592629, 0x459262f, "mov rbx, rdx; add rbx, rdx")
check(0x4592745, 0x4592750, "mov qword ptr [r14], rbx; mov qword ptr [r14 + 8], r15; mov qword ptr [r14 + 0x10], rbx")
print(f"description={rip(0x389779f):x} scalar_hex={rip(0x45926c8):x}")

# Propagate distinct byte origins, including across overlapping stack moves.
# Only tag and fields +8..55 are meaningful for this variant.
def transfer(child, corrupt=None):
    data = {}
    def keys(i, operand):
        if operand.type == X86_OP_MEM:
            assert not operand.mem.index
            base, offset = i.reg_name(operand.mem.base), operand.mem.disp
            assert base in ("rsp", "rbx")
        else:
            assert operand.type == X86_OP_REG
            name = i.reg_name(operand.reg)
            base = {"cl":"ecx", "al":"eax", "di":"edi", "r9b":"r9d"}.get(name, name)
            offset = 0
        return [(base, offset+j) for j in range(operand.size)]

    def moves(start, end):
        for i in block(start, end):
            if i.address == corrupt:
                raw = bytearray(i.bytes)
                raw[i.disp_offset] ^= 8
                i, = md.disasm(bytes(raw), i.address)
            assert i.mnemonic in ("mov", "movzx", "movups", "movaps", "movdqu", "movdqa")
            dst, src = (keys(i, op) for op in i.operands)
            values = [data.get(k) for k in src]
            data.update(zip(dst, values + [None]*(len(dst)-len(src))))

    active = [0, *range(8, 56)]
    data.update({("rsp", 16+k): k for k in active})
    if child:
        moves(0x392c914, 0x392c91e)
        moves(0x392c948, 0x392c989)
    else:
        moves(0x392c808, 0x392c80d)
        moves(0x392c828, 0x392c8ba)
    passed = [data.get(("rbx", k)) for k in range(88)]
    data = {("rsp", 128+k): v for k, v in enumerate(passed)}
    moves(0x38bf25c, 0x38bf265)
    moves(0x38bf376, 0x38bf406)
    moves(0x38bf2ca, 0x38bf357)
    return [k for k in active if data.get(("rsp", 128+k)) != k]


check(0x38bf406, 0x38bf40b, "jmp 0x38bf2ca")
check(0x38bf357, 0x38bf364, "lea rdi, [rsp + 0x80]; call 0x38f9750")
for child, site in [(False, 0x392c8ae), (True, 0x392c96e)]:
    assert transfer(child) == []
    bad = transfer(child, site)
    assert bad
    print("child" if child else "head", "tag+fields 49/49", f"corrupt_store={site:x} disp^8 rejected offsets={bad}")

check(0x38f9754, 0x38f976a, "movzx eax, byte ptr [rdi]; cmp eax, 0xa; ja 0x38f97e1; mov ecx, 0x6fe; bt ecx, eax; jae 0x38f9772")
check(0x38f9772, 0x38f9782, "test eax, eax; jne 0x38f97a8; mov rsi, qword ptr [rdi + 8]; mov rax, rsi; neg rax; jo 0x38f9799")
check(0x38f9799, 0x38f97a8, "mov rsi, qword ptr [rdi + 0x20]; test rsi, rsi; je 0x38f976a; mov rdi, qword ptr [rdi + 0x28]; jmp 0x38f97fb")
check(0x38f97fb, 0x38f980a, "xor edx, edx; add rsp, 8; pop rbx; pop r14; jmp qword ptr [rip + 0x2be5c96]")
slot = rip(0x38f9804)
rela = elf.get_section_by_name(".rela.dyn")
rows = [(rela["sh_addr"]+24*j, info, addend) for j, (at, info, addend)
        in enumerate(iter_unpack("<QQq", rela.data())) if at == slot]
assert len(rows) == 1
record, kind, target = rows[0]
assert (slot, kind, target) == (0x64df4a0, 8, 0x635de30)
assert rip(0x38f9790) == slot
print(f"rela={record:x} raw={read(record,24).hex()} slot={slot:x} RELATIVE={target:x}")
entry = list(md.disasm(read(target, 25), target))
ins.update((i.address, i) for i in entry)
check(target+4, target+25, "cmp rsi, 0x1000; ja 0x635ded0; test edx, edx; jne 0x635ded0")
print("PASS static only")
