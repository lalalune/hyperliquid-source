"""MIT. Static field provenance over two bounded straight-line copy paths."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from struct import unpack_from

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_OP_MEM, CS_OP_REG, CS_OP_IMM
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")

node = Path("artifacts/node/115/hl-node").read_bytes()
digest = sha256(node).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", digest)
elf = ELFFile(BytesIO(node))
assert elf["e_machine"] == "EM_X86_64" and elf.little_endian
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True


def read(section, va, length):
    sec = elf.get_section_by_name(section)
    off = va - sec["sh_addr"]
    assert 0 <= off <= sec["sh_size"] - length
    pos = sec["sh_offset"] + off
    return node[pos:pos + length]


def decode(data, va):
    ins = {i.address: i for i in md.disasm(data, va)}
    assert sum(i.size for i in ins.values()) == len(data)
    return ins


def body(fde, start, end, expected):
    # These CIEs use DW_EH_PE_pcrel | DW_EH_PE_sdata4 for the initial PC.
    length, back, delta, size = unpack_from("<IIiI", read(".eh_frame", fde, 16))
    cie = fde + 4 - back
    assert cie in (0xca6ed8, 0x103d604)
    assert read(".eh_frame", cie + (16 if cie == 0xca6ed8 else 23), 1) == b"\x1b"
    assert length >= 12 and fde + 8 + delta == start and start + size == end
    data = read(".text", start, size)
    assert sha256(data).hexdigest() == expected
    print(f"FDE {fde:#x} [{start:#x},{end:#x}) {size} sha256={expected}")
    return decode(data, start)


collector = body(0x125fde8, 0x3d6bc30, 0x3d6c08a,
                 "d3fdec4e174ef5d5062f7ba88667805a3aaead477e0ffc7054506ac69b4ede04")
caller = body(0xe9e4f8, 0x4353990, 0x4353ec4,
              "95bd0889bb9ee33ed281acee145a888e094de359fce5e5698b6ba607c51133b5")
sub = body(0xea5568, 0x43be060, 0x43be091,
           "ddc8e1d31bf3e406e23cd98cc4d8f38975b0d0d0a54b4db2dedbbe9dfa7fdb91")
enc = body(0x1299da4, 0x432bb90, 0x432bd23,
           "399ee83a086c4db467aa46e78ac72e853854aa688896a569665fc8c6cd8514fc")


def block(code, a, b):
    while a < b:
        yield code[a]
        a += code[a].size
    assert a == b


def show(code, a, b):
    for i in block(code, a, b):
        print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())


show(collector, 0x3d6bc49, 0x3d6bc73)
assert collector[0x3d6bc49].operands[1].imm == caller[0x4353d97].operands[1].imm == -(1 << 63)
for site in (0x3d6bce9, 0x3d6bef7):
    assert collector[site].mnemonic == "call" and collector[site].operands[0].imm == 0x4353990
    show(collector, 0x3d6bce0 if site == 0x3d6bce9 else 0x3d6bee9, site + 16 + collector[site + 16].size)
for a, b in [(0x43539ae, 0x43539e5), (0x43539f6, 0x4353a34),
             (0x4353adc, 0x4353b28), (0x4353b51, 0x4353b5c),
             (0x4353c51, 0x4353ce6), (0x4353ce6, 0x4353d70),
             (0x4353d74, 0x4353d85), (0x4353d97, 0x4353eb7)]:
    show(caller, a, b)
show(sub, 0x43be060, 0x43be091)
show(enc, 0x432bb9e, 0x432bc1f)
show(enc, 0x432bc1f, 0x432bc55)
show(enc, 0x432bc69, 0x432bc8c)
show(enc, 0x432bc99, 0x432bcb0)

assert [i.mnemonic for i in sub.values()] == (
    "mov sub mov sbb mov sbb mov sbb movups movups movups movups setb ret".split())
assert [i.mnemonic for i in block(caller, 0x4353c99, 0x4353ce6)] == (
    "xor sub sbb sbb sbb mov sbb or or or or movzx cmove test je movzx cmp mov lea jne".split())
for pc, dest in [(0x4353ccb, 0x4353d97), (0x4353da5, 0x4353d7e),
                 (0x4353ce0, 0x4353da7), (0x4353cf6, 0x43be060),
                 (0x4353db7, 0x43be060), (0x4353d6b, 0x4353e09),
                 (0x4353e61, 0x432bb90), (0x4353eb2, 0x4353d82)]:
    assert caller[pc].operands[0].imm == dest
assert enc[0x432bbbc].bytes[-4:].hex() == "a9059cbb"
assert [enc[a].operands[1].mem.disp for a in
        (0x432bbe5, 0x432bbe8, 0x432bbec, 0x432bbf0, 0x432bbd3, 0x432bbdd)] == [
            0, 8, 16, 24, 32, 48]


def trace(code, greater):
    # Map each copied byte to its source. Pointers are offsets into separate
    # symbolic regions. Start after comparison, on the no-borrow continuation.
    mem, regs = {}, {}
    ptr = {"rsp": 0, "r13": 0x1000}
    labels = {"A": 0x90, "B": 0x120, "C": 0x140, "D": 0x30}
    for label, start in labels.items():
        for j in range(32 if label == "D" else 20):
            mem[start+j] = (label, j)

    def address(op):
        assert op.type == CS_OP_MEM and not op.mem.index
        return ptr[i.reg_name(op.mem.base)] + op.mem.disp

    def fetch(pos, n):
        return [mem[pos+j] for j in range(n)]

    start, end = (0x4353d02, 0x4353d6b) if greater else (0x4353dc3, 0x4353e09)
    for a, b in [(start, end), (0x4353e09, 0x4353e61), (0x4353e66, 0x4353eb2)]:
        for i in block(code, a, b):
            dst, src = i.operands
            name = i.reg_name(dst.reg) if dst.type == CS_OP_REG else None
            if i.mnemonic == "lea":
                ptr[name] = address(src)
                continue
            if i.address == 0x4353e5e:
                assert i.op_str == "rdi, r13"
                ptr["rdi"] = ptr["r13"]
                continue
            n = dst.size
            if i.mnemonic == "xorps":
                assert dst.reg == src.reg
                value = [0]*n
            else:
                assert i.mnemonic in ("mov", "movups", "movaps", "movdqa", "movdqu")
                if src.type == CS_OP_MEM:
                    value = fetch(address(src), n)
                elif src.type == CS_OP_IMM:
                    value = list(src.imm.to_bytes(n, "little"))
                else:
                    value = regs[i.reg_name(src.reg)]
            assert len(value) == n
            if name:
                regs[name] = value
                ptr.pop(name, None)
            else:
                mem.update(enumerate(value, address(dst)))
        if b == 0x4353e61:
            assert ptr["rsi"] == 0x30 and ptr["rdi"] == 0x1000
            argument = fetch(ptr["rsi"], 52)
            regs.clear()
            ptr = {"rsp": 0, "r13": 0x1000}
    return argument, fetch(0x1018, 81)


def check(code, greater):
    argument, suffix = trace(code, greater)
    recipient, other = ("B", "A") if greater else ("A", "B")

    def field(label, size=20):
        return [(label, j) for j in range(size)]

    assert argument == field("D", 32) + field(recipient), "recipient or amount"
    assert suffix == list((200000).to_bytes(8, "little")) + [0]*32 + field(other) + field("C") + [3]
    print(f"Q{'>' if greater else '<'}Y RSI=[D,{recipient}] out+0x18=[200000,zero32,{other},C,3]")


for direction in (True, False):
    check(caller, direction)
# Misroute the common 16-byte recipient load to B. All bytes still defined.
bad = bytearray(read(".text", 0x4353e3b, 8))
assert bad[4:] == (0x100).to_bytes(4, "little")
bad[4] = 0x20
mutated = {**caller, **decode(bad, 0x4353e3b)}
assert trace(mutated, True) == trace(caller, True)
arg, tail = trace(mutated, False)
original, original_tail = trace(caller, False)
assert tail == original_tail
assert [j for j in range(52) if arg[j] != original[j]] == list(range(32, 48))
try:
    check(mutated, False)
except AssertionError as error:
    assert str(error) == "recipient or amount"
    print("PASS 0x4353e3f 00->20 rejected: Q<Y recipient[0:16] changed, Q>Y unchanged")
else:
    raise AssertionError("corrupt pointer accepted")

vendor = Path("src/node115-l1-block-number-precompile/vendor")
for name, expected in [
    ("alloy-sol-macro-1.8.1/Cargo.toml", "f32cb8485a2db0055f366da2bb680c57ad1eec82e21a14a694ba752154c569ad"),
    ("alloy-sol-macro-1.8.1/src/lib.rs", "57a689b2dda03409b370f7edd6aedd788c5cd999e4474a1f0f7e8f1a5cb1e62d"),
    ("alloy-sol-macro-expander-1.8.1/src/expand/function.rs", "510f57855335e3e29625a28be8b9c3e1c81d85962269c5239b8e414c6481adff"),
    ("alloy-sol-types-1.7.3/src/types/function.rs", "39723fbbda289e401d86906cc628fb17870313db22d110bb6abe87edf19dba99"),
]:
    assert sha256((vendor / name).read_bytes()).hexdigest() == expected
    print(name, expected)

# Join the native probe's distinctive field patterns to the encoder's loads
# and reversed limb stores. The probe never reads target material.
layout, wire = Path(__file__).with_name("probe.log").read_text().splitlines()
assert layout == "transfer(address,uint256) size=56 quantity=0 recipient=32"
fixture = bytes(range(128, 160)) + bytes(range(1, 21))


def loaded(ins):
    dst, src = ins.operands
    assert ins.reg_name(src.mem.base) == "r15"
    return fixture[src.mem.disp:src.mem.disp + dst.size]


address = loaded(enc[0x432bbd3]) + loaded(enc[0x432bbdd])
limbs = {i.operands[0].reg: loaded(i) for i in block(enc, 0x432bbe5, 0x432bbf4)}
for i in block(enc, 0x432bc1f, 0x432bc2b):
    assert i.mnemonic == "bswap"
    reg = i.operands[0].reg
    limbs[reg] = limbs[reg][::-1]
words = bytearray(64)
words[12:32] = address
for i in block(enc, 0x432bc45, 0x432bc55):
    dst, src = i.operands
    words[dst.mem.disp:dst.mem.disp + 8] = limbs[src.reg]
result = bytearray(enc[0x432bbbc].bytes[-4:]) + bytearray(64)
lanes = {}
for i in block(enc, 0x432bc69, 0x432bc8c):
    dst, src = i.operands
    if dst.type == CS_OP_REG:
        lanes[dst.reg] = words[src.mem.disp:src.mem.disp + 16]
    else:
        result[dst.mem.disp:dst.mem.disp + 16] = lanes[src.reg]
assert len(result) == 68 and result.hex() == wire
print("probe", layout)
print("PASS 68/68 wire bytes", wire)
