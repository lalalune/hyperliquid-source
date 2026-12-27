"""RE-007 #3925. Static operand comparison only. Run from the repository root."""
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
import mmap
import capstone as cs

digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
fd = Path("artifacts/node/115/hl-node").open("rb")
elf = mmap.mmap(fd.fileno(), 0, access=mmap.ACCESS_READ)
if not __debug__ or sha256(elf).hexdigest() != digest:
    raise SystemExit("Require assertions and node #115")
print("RE-007 #3925", digest)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ins = {}
# PC-relative start and range fields in .eh_frame (file offsets).
for pos, start, size in [(0xe0054c, 0x3694920, 649), (0xebf1c0, 0x44a9430, 895),
                         (0x11d9960, 0x326d210, 6824), (0x120399c, 0x3733060, 834),
                         (0xe00d18, 0x36a0200, 1709)]:
    rel, length = unpack_from("<iI", elf, pos)
    assert (pos + rel, length) == (start, size)
    raw = elf[start-4096:start-4096+size]
    body = list(md.disasm(raw, start))
    assert sum(i.size for i in body) == size
    ins.update((i.address, i) for i in body)
    print("FDE", hex(start), size, sha256(raw).hexdigest())

def check(pc, expected):
    i = ins[pc]
    assert i.mnemonic + " " + i.op_str == expected, hex(pc)
    return i

def mem(pc, base, width=8, op=-1):
    i = ins[pc]
    o = i.operands[op]
    assert o.type == cs.CS_OP_MEM and o.size == width
    assert i.reg_name(o.mem.base) == base
    return o.mem.disp

def rip(pc):
    return pc + ins[pc].size + mem(pc, "rip")

def name(pc, value):
    addr = rip(pc)
    assert elf[addr:addr+len(value)] == value
    print(hex(pc), hex(addr), value.decode())

# Actual .rela.dyn -> .dynsym -> .dynstr binding for the three copies.
slot = rip(0x37331eb)
assert slot == rip(0x3733137)
matches = [(info, add) for p in range(0x6be8, 0x6be8+0x163cc8, 24)
           for addr, info, add in [unpack_from("<QQq", elf, p)] if addr == slot]
[(info, add)] = matches
assert (info & 0xffffffff, add) == (6, 0)
s = 0x3af0 + unpack_from("<I", elf, 0x340 + 24*(info >> 32))[0]
assert elf[s:s+7] == b"memcpy\0"
print(hex(slot), "memcpy")
name(0x3733167, b"BoleToken")
name(0x326db66, b"LegMap")
name(0x326dbed, b"UsdcPx")
name(0x326e678, b"l")
check(0x3733158, "mov ecx, 9")
check(0x3733194, "call 0x326d210")
check(0x326d221, "mov rbx, rdi")
check(0x326db59, "mov ecx, 6")
check(0x326db6d, "call 0x2f793e0")
check(0x326dbe0, "mov ecx, 6")
check(0x326dbf4, "call 0x2f721c0")
check(0x326e2fa, "je 0x326e670")
check(0x326dc11, "mov qword ptr [rsp + 0x1a0], rax")
check(0x326e30e, "mov r14, qword ptr [rsp + 0x1a0]")
px = mem(0x326e34f, "rbx", op=0)
assert ins[0x326e34f].op_str.endswith(", r14")

# Four 16-byte lanes in the successful named-field arm.
lanes = []
for store, load, out in [(0x326db8a,0x326e373,0x326e37b),
                         (0x326db7a,0x326e367,0x326e36f),
                         (0x326dbb7,0x326e37f,0x326e38f),
                         (0x326dbaf,0x326e387,0x326e393)]:
    assert mem(store,"rsp",16,0) == mem(load,"rsp",16)
    assert ins[load].operands[0].reg == ins[out].operands[1].reg
    lanes.append(mem(out,"rbx",16,0))
assert lanes == [64,80,96,112] and px == 16

# Track a byte of the Reserve result through the two staging copies and append.
start = mem(0x3733188,"rsp")
copies = [(mem(src,"rsp"), mem(dst,"rsp"), ins[n].operands[1].imm)
          for src,dst,n in [(0x37331e6,0x37331de,0x37331d9),
                            (0x3733211,0x3733209,0x3733204)]]
check(0x37331f2, "call r14")
check(0x3733219, "call r14")
check(0x3733226, "jne 0x37330e0")
check(0x37330ec, "mov qword ptr [rax + rcx], r15")
check(0x3733122, "lea rdi, [rax + rcx]")
copies.append((mem(0x373312f,"rsp"),ins[0x3733126].operands[1].imm,
               ins[0x373312a].operands[1].imm))
def append(offset):
    addr = start + offset
    for src,dst,n in copies:
        assert src <= addr and addr+8 <= src+n
        addr += dst-src
    return addr

check(0x44a9671, "add r14, 0x58")
check(0x44a9682, "xor ecx, ecx")
check(0x44a9684, "mov r8, r14")
check(0x44a9687, "call 0x3694920")
check(0x369492b, "mov r12, r8")
check(0x369492e, "mov ebp, ecx")
check(0x36949d9, "call 0x4556410")
check(0x3694a2c, "mov edx, ebp")
check(0x3694a2e, "xor dl, 1")
check(0x3694a31, "movzx r12d, dl")
check(0x3694a35, "mov edx, r12d")
check(0x3694a38, "shl edx, 5")
check(0x3694a3b, "mov r10, qword ptr [rax + rdx + 0x58]")
check(0x3694b1f, "mul r10")
stride = ins[0x37330e5].operands[2].imm
assert stride == ins[0x36949ff].operands[2].imm == 184
assert ins[0x3694966].operands[2].imm == stride-8
bias = ins[0x3694a09].operands[1].imm
check(0x36a021a, "mov qword ptr [rsp + 8], rdi")
check(0x36a02fc, "mov rax, qword ptr [rsp + 8]")
writer = [mem(0x36a0282,"rdi"),mem(0x36a0305,"rax")]
for side in (0,1):
    k = side ^ 1
    field = mem(0x3694a3b,"rax") + (k << 5)
    row = append(lanes[2*k]+24)
    assert field == writer[k] and field+bias == row
    print("side",side,"leg",k,"Reserve",hex(field),"row",hex(row))
    for label,wrong in [("UsdcPx",px),("opposite",writer[1-k]),
                        ("no key",row),("preceding word",field-8)]:
        assert wrong+bias != row
        print("reject",label,hex(wrong))
print("PASS")
# Raw operand record for review, including the field flag and copy paths.
for lo,hi in [(0x326db4a,0x326dc1e),(0x326e2f5,0x326e397),
              (0x37330e0,0x373313d),(0x3733158,0x373323c),
              (0x369495f,0x369496d),(0x36949d3,0x3694a40),
              (0x3694b13,0x3694b22),(0x44a9671,0x44a968c),
              (0x36a0282,0x36a0286),(0x36a02fc,0x36a0309)]:
    for pc,i in ins.items():
        if lo <= pc < hi:
            print(hex(pc), i.mnemonic, i.op_str)
