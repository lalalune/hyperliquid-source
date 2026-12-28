"""Static RE-005 comparison. Run from repository root with python3 -I."""
import hashlib
import json
import struct
import sys
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_OP_MEM
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")

sha = lambda b: hashlib.sha256(b).hexdigest()
root = Path("research/work-items")
packet = Path(__file__).resolve().parent
prior = (root / "RE-007-i3920-dex-registry-outcome-encoders/offline.log").read_bytes()
assert sha(prior) == "95339041e1ba6ec3fe1df2b4f8d5f0d40840c2a98d2289012053214fe93f8132"
assert (packet / "original.log").read_bytes() in prior
data = (root / "RE-010-dex-named-outcomes/census.json").read_bytes()
assert sha(data) == "638ed5189462d582d5c079aec7730fffb8c664f2a3bf3aad5881a37760a1c3bc"
census = json.loads(data)
node = open("artifacts/node/115/hl-node", "rb")
digest = hashlib.file_digest(node, "sha256").hexdigest()
assert digest == census["target_sha256"] == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", digest)
elf = ELFFile(node)
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True


def read(section, addr, size):
    s = elf.get_section_by_name(section)
    off = addr - s["sh_addr"]
    assert 0 <= off <= s["sh_size"] - size
    node.seek(s["sh_offset"] + off)
    return node.read(size)


def body(addr, size):
    # This ELF uses datarel/sdata4 search entries and pcrel/sdata4 FDE PCs.
    h = elf.get_section_by_name(".eh_frame_hdr")["sh_addr"]
    hdr = read(".eh_frame_hdr", h, 12)
    assert hdr[:4].hex() == "011b033b"
    lo, hi = 0, int.from_bytes(hdr[8:], "little")
    while lo < hi:
        mid = (lo + hi) // 2
        pc, p = struct.unpack("<ii", read(".eh_frame_hdr", h+12+8*mid, 8))
        if h+pc < addr:
            lo = mid+1
        elif h+pc > addr:
            hi = mid
        else:
            fde = h+p
            delta, length = struct.unpack("<iI", read(".eh_frame", fde+8, 8))
            assert (fde+8+delta, length) == (addr, size)
            b = read(".text", addr, size)
            print("FDE", hex(fde), hex(addr), size, sha(b))
            return b
    raise ValueError(hex(addr))


def decode(b, addr):
    ins = list(md.disasm(b, addr))
    assert ins[-1].address + ins[-1].size == addr + len(b)
    return ins


def loads(ins, reg):
    return [(o.mem.disp, o.size) for i in ins if i.mnemonic.startswith("mov")
            for o in i.operands[1:] if o.type == CS_OP_MEM and i.reg_name(o.mem.base) == reg]


with open(sys.argv[1], "rb") as obj:
    e = ELFFile(obj)
    assert e["e_machine"] == "EM_X86_64"
    stride, wide = struct.unpack("<QQ", e.get_section_by_name(".rodata.ROW_BYTES").data())
    for name, base, expected in [("rows", "rdi", [(8, 8), (16, 8)]),
                                 ("fields", "rsi", [(8, 16), (32, 16)])]:
        code = e.get_section_by_name(".text."+name).data()
        ins = decode(code, 0)
        assert loads(ins, base) == expected
        print(name, sha(code), [(i.mnemonic, i.op_str) for i in ins])
    offsets = [d+j for d, width in loads(ins, "rsi") for j in range(0, width, 8)]

parent = decode(body(0x44bfe10, 551), 0x44bfe10)
target = 0x419a670
child = decode(body(target, 1062), target)
index = {i.address: i for i in parent+child}


def check(a, op, args):
    i = index[a]
    assert (i.mnemonic, i.op_str) == (op, args)
    print(hex(a), op, args)


for a, length, literal in [(0x44bffa8, 0x44bffaf, b"namedOutcomes"),
                           (0x44bffc6, 0x44bffd0, b"UnvalidatedCollection"),
                           (0x419a9f8, 0x419aa03, b"expected tuple")]:
    i = index[a]
    ptr = i.address+i.size+i.operands[1].mem.disp
    assert i.mnemonic == "lea" and index[length].operands[1].imm == len(literal)
    assert read(".rodata", ptr, len(literal)) == literal
    print(hex(a), hex(ptr), literal)
check(0x44bffc2, "add", "r14, 0x60")
check(0x44bffd8, "mov", "r8, r14")
check(0x44bffdb, "call", hex(target))
assert loads(child, "r8") == [(8, 8), (16, 8)]
check(0x419a806, "add", f"r12, {stride:#x}")
check(0x419a9cd, "add", f"r14, {stride:#x}")
check(0x419a8df, "mov", "byte ptr [rcx + rax], 0x92")
check(0x419a6c9, "shr", "rax, 0x20")
limit = index[0x419a92b]
assert limit.mnemonic == "cmp" and limit.operands[1].imm & 0xffffffff == 0xffffffff
print(hex(limit.address), limit.mnemonic, limit.op_str)
assert stride == 48 and wide == 96 and wide != stride
print("row stride accepted", stride, "rejected", wide)
array, end = 0x3d50270, 0x41acea0
strings = []
for n, i in enumerate(child):
    if i.mnemonic != "call":
        continue
    print(hex(i.address), "call", i.op_str)
    if i.op_str in ("0x41c6110", "0x41c6610"):
        pair = child[n-3:n-1]
        start = 2 * (len(strings) % 2)
        strings.append(i.op_str)
        assert all(p.mnemonic == "mov" for p in pair)
        assert [p.reg_name(p.operands[0].reg) for p in pair] == ["rsi", "rdx"]
        assert [p.operands[1].mem.disp for p in pair] == offsets[start:start+2]
        print(" ", pair[0].op_str, pair[1].op_str)
    if i.op_str == hex(array) and i.address != 0x419a709:
        assert child[n-1].op_str == "edx, 2"
assert strings == ["0x41c6110"]*4 + ["0x41c6610"]*2 + ["0x41c6110"]*2
calls = [i.op_str for i in child if i.mnemonic == "call"]
assert [calls.count(hex(x)) for x in (array, end, 0x41c6110, 0x41c6610)] == [4, 1, 6, 2]

# Use only fields in the sibling Rust object's relocation table.
edges = {0x25e7940: array, 0x25eab50: 0x3d52310, 0x231dc90: 0x43bd550,
         0x231e050: 0x43bd910, 0x64df4a0: 0x64df4a0, 0x64df508: 0x64df508,
         0x63f0a50: 0x63f0a50}
for ref, addr in [(0x25e7940, array), (0x227e2e0, end)]:
    r = census["helpers"][str(ref)]
    assert r["comparison"]["relocation_qualified"] and "14FallibleWriter" in r["symbol"]
    print(r["symbol"])
    size = r["end"]-ref
    old, new = body(ref, size), body(addr, size)
    assert sha(old) == r["target_body_sha256"]
    expected = bytearray(old)
    mask = set()
    for rel in r["relocations"]:
        k = rel["offset"]
        assert rel["width"] == 4 and rel["addend"] == -4
        dest = ref+k+4+struct.unpack_from("<i", old, k)[0]
        struct.pack_into("<i", expected, k, edges[dest]-addr-k-4)
        mask.update(range(k, k+4))
        print(k, hex(dest), hex(edges[dest]))
    diff = [j for j in range(size) if old[j] != new[j]]
    assert set(diff) <= mask and expected == new
    print("raw differences", diff, "fixed equal", size-len(mask))
    for j in range(size):
        corrupt = bytearray(new)
        corrupt[j] ^= 1
        assert corrupt != expected
    print("rejected single-byte flips incl operands", size)
