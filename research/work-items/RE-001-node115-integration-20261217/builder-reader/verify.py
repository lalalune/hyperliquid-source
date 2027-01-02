"""Static #115 owner-map projection and deterministic, synthetic comparison inputs."""
import contextlib
import hashlib
import io
from pathlib import Path
import runpy
import struct
import sys


def log(*args):
    print(*args, file=sys.stderr)


previous = Path("research/work-items/RE-001-node115-integration-20261217/approved-builders")
raw = io.TextIOWrapper(io.BytesIO())
checks = io.StringIO()
with contextlib.redirect_stdout(raw), contextlib.redirect_stderr(checks):
    earlier = runpy.run_path(str(previous / "verify.py"))
if not (checks.getvalue() == (previous / "trace.txt").read_text()):
    raise AssertionError()
q = earlier["q"]
log(checks.getvalue().splitlines()[0])
log("approved-builders trace", q["sha"](checks.getvalue().encode()))
route, = [r for r in q["rows"] if r[1] == "maxBuilderFee"]
if not ([int(route[0]), route[2], route[21], int(route[24]), route[28]] == [
    28, 0x2976863, 0x2a43d70, 31, 0x2f00030]):
    raise AssertionError()
log(next(s for s in earlier["routes"].getvalue().splitlines() if "\tmaxBuilderFee\t" in s))

sites = """273bf30 273e298 273e2a7 273e2bb 273e2bf 273e2c9 273e2dc 273e2e0 273e2ea
29738e0 29748d8 29748ee 29748f1 29748f8 29748fe 297578e 2975bf2 2975bf6 2975c0c 2975c0f 2976866 2976870 2976879 2976887 297689e
2a43d70 2a43efb 2a43f00 2a43f0a 2a43f12 2a43f18 2a43f1d 2a43f27 2a43f2a 2a43f30 2a43f40 2a43f4c 2a43f50 2a43f89 2a43f97 2a43fb0 2a43fcf 2a43ff5 2a440b9 2a440be 2a440c8 2a441d5 2a441d9 2a44201 2a44206 2a4420f 2a44218 2a44224 2a4422b 2a44232 2a4423a 2a4423e 2a44264 2a44295 2a4429d 2a442a1 2a444f5
2b6e2b0 2b6e2bb 2b6e2c2 2b6e2c8 2b6e2ce 2b6e2d6 2b6e2e9 2b6e30b 2b6e30f 2b6e322 2b6e339 2b6e346 2b6e350 2b6e354 2b6e359
2b6e540 2b6e547 2b6e554 2b6e561 2b6e56e 2b6e5ac 2b6e5b4 2b6e5be 2b6e610
2b41610 2b41611 2b41730 2b4176a 2b41771 2b41788 2b417dd
26fe590 26fe597 26fe5c9 26fe5f6 26fe607 26fe60e 26fe61b 26fe624 26fe637 26fe660 26fe672
2eeae10 2eeae17 2eeae20 2eeae26 2eeae2e 2eeae3f 2eeae6d 2eeae71 2eeaffb 2eeb002 2eeb006 2eeb028 2eeb045 2eeb052 2eeb055 2eeb05f 2eeb066 2eeb074 2eeb07c 2eeb08e 2eeb0c0 2eeb0d6 2eeb0da 2eeb0f7
2f07b70 2f07bc0 2f07c37 2f07c50 2f07c5f 2f07c7b 2f07d19 2f07d1d
2f00c30 2f01481 2f01488
2f00030 2f00077 2f002e3
2ee1ee0 2ee1eee 2ee1ef4 2ee1f10 2ee1f33 2ee1f37 2ee1f7b 2ee1f9b 2ee1faa 2ee1fb6 2ee1fd7 2ee1fdf 2ee1ffe 2ee2009 2ee2040"""
ins = {}
for line in sites.splitlines():
    start, *pcs = [int(s, 16) for s in line.split()]
    ops = q["lookup"](start)
    end, sha = q["frames"][start]
    log(f"FDE 0x{start:x}..0x{end:x} {sha}")
    for pc in pcs:
        i = ins[pc] = ops[pc]
        log(f"{pc:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")


def imm(pc):
    arg = ins[pc].operands[-1]
    if not (arg.type == q["X86_OP_IMM"]):
        raise AssertionError()
    return arg.imm


def disp(pc):
    arg = ins[pc].operands[-1]
    if not (arg.type == q["X86_OP_MEM"]):
        raise AssertionError()
    return arg.mem.disp


def literal(pc, n):
    return q["read"](".rodata", q["rip"](ins[pc]), n)


if not (literal(0x273e298, imm(0x273e2a7)) == b"maxBuilderFee"):
    raise AssertionError()
if not (literal(0x273e2bf, imm(0x273e2c9)) == b"user"):
    raise AssertionError()
if not (literal(0x273e2e0, imm(0x273e2ea)) == b"builder"):
    raise AssertionError()
if not (imm(0x273e2dc) == disp(0x2976879) == disp(0x273e2bb)+20):
    raise AssertionError()
for pc, dest in ((0x2a43f0a, 0x2b6e2b0), (0x2a440c8, 0x2b6e2b0),
                 (0x2b6e322, 0x2b6e540), (0x2b6e346, 0x26fe590), (0x2b6e5b4, 0x2b41610),
                 (0x2a44201, 0x24c65e0), (0x2a44264, 0x24c65e0), (0x2f00077, 0x2ee1ee0)):
    if not (q["direct"](ins[pc]) == dest):
        raise AssertionError()
state_at, table_at = disp(0x2a43f00), imm(0x2a43efb)
if not (state_at == disp(0x2a440be) == 0xb00):
    raise AssertionError()
if not (table_at == imm(0x2a440b9) == earlier["imm"](0x2a4e4c4)+earlier["disp"](0x2ef4058) == 0x13f8):
    raise AssertionError()
if not (disp(0x2b6e2bb) == disp(0x2eeae17) == 16):
    raise AssertionError()
if not (disp(0x2eeaffb) == imm(0x2b6e339) == 24):
    raise AssertionError()
if not (imm(0x2b6e5ac) == imm(0x2a43f89) == 20):
    raise AssertionError()
stride = 1 << imm(0x2eeb074)
key_at = disp(0x2eeb07c)
if not (stride == 1 << imm(0x26fe61b) == 1 << imm(0x2b6e359) == 256):
    raise AssertionError()
if not (key_at == disp(0x26fe624) == disp(0x2b6e2d6) == 232):
    raise AssertionError()
if not (key_at+16 == disp(0x26fe637) == disp(0x2eeb08e) == disp(0x2b6e2e9)):
    raise AssertionError()
if not (imm(0x26fe597) == imm(0x2eeb002) == 57):
    raise AssertionError()
if not (imm(0x26fe672) == imm(0x2eeb0d6) == 16):
    raise AssertionError()
if not (imm(0x2a44232) == imm(0x2a44295) == 5):
    raise AssertionError()
if not (imm(0x2a4423a) == imm(0x2a4429d) == 24):
    raise AssertionError()
if not (disp(0x2f07d1d) == imm(0x2a43fb0) == 8):
    raise AssertionError()
if not (disp(0x2a43f4c) == imm(0x2f07d19) == 96):
    raise AssertionError()
if not (disp(0x2a43ff5) == disp(0x2f07bc0) == 320):
    raise AssertionError()
if not (imm(0x29748f8) == 31 and disp(0x2f01481) == 8):
    raise AssertionError()
if not (q["direct"](ins[0x2f01488]) == 0x2f00030):
    raise AssertionError()
if not (imm(0x2f002e3) == 200 and imm(0x2ee1eee) == 20):
    raise AssertionError()
pairs = literal(0x2ee1f10, 200)
if not (pairs == literal(0x2ee1fdf, 200) == literal(0x2ee1ffe, 200)):
    raise AssertionError()
if not (pairs == b"".join(b"%02d" % n for n in range(100))):
    raise AssertionError()


def unsigned(n):
    out = b""
    while n > imm(0x2ee1fb6):
        n, rem = divmod(n, imm(0x2ee1fd7))
        out = pairs[rem*2:rem*2+2]+out
    if n < imm(0x2ee1f9b):
        return bytes([n | imm(0x2ee1faa)]) + out
    return pairs[n*2:n*2+2]+out


def placement(ops, key):
    """Evaluate the unbranched owner bucket arithmetic on a synthetic 20-byte address."""
    if not (len(key) == 20):
        raise AssertionError()
    table = bytes(56) + bytes(range(16))
    regs = {}
    mask = (1 << 64)-1
    for i in ops:
        dst, src = i.operands
        name = i.reg_name(dst.reg)
        if not (dst.size == 8 or name == 'ebx'):
            raise AssertionError()
        if name == 'ebx':
            name = 'rbx'
        if src.type == 3:
            buf = {"rdi": table, "rcx": key}[i.reg_name(src.mem.base)]
            if not (not src.mem.index):
                raise AssertionError()
            off = src.mem.disp
            arg = int.from_bytes(buf[off:off+src.size], "little")
        elif src.type == 2:
            arg = src.imm
        else:
            if not (src.type == 1):
                raise AssertionError()
            arg = regs[i.reg_name(src.reg)]
        if i.mnemonic in ("mov", "movabs"):
            result = arg
        elif i.mnemonic == "add":
            result = regs[name] + arg
        elif i.mnemonic == "xor":
            result = regs[name] ^ arg
        elif i.mnemonic == "or":
            result = regs[name] | arg
        elif i.mnemonic == "rol":
            result = (regs[name] << arg) | (regs[name] >> (64-arg))
        else:
            raise ValueError(i.mnemonic)
        regs[name] = result & mask
    return regs["r9"]


ops = [i for i in q["code"](0x2eeae10) if 0x2eeae6d <= i.address <= 0x2eeaff4]
log("straight-line index operations", len(ops))
for value, expected in ((0x11, (94, 15)), (0x22, (3, 14)), (0x33, (90, 15))):
    h = placement(ops, bytes([value])*20)
    if not ((h >> 57, h & 15) == expected):
        raise AssertionError()
    log(f"owner={value:02x}*20 hash={h:#018x} tag={h>>57} start16={h&15}")

# Build physical row images independently of the Rust reader. Emit a compact
# stream of mappings and expected wire bytes. Every address here is synthetic.
state, rows, control = 0x20000, 0x30000, 0x40000
owners = [bytes([i])*20 for i in range(1, 29)]
pages = {1: bytearray(state_at+8), state: bytearray(table_at+72),
         rows: bytearray(stride*len(owners)), control: bytearray([255]*48)}
struct.pack_into("<Q", pages[1], state_at, state)
struct.pack_into("<4Q", pages[state], table_at+8, rows, len(owners), control, 31)
pages[state][table_at+56:] = bytes(range(16))
queries = []
crossed = wrapped = 0
boundaries = (1, 9, 10, 99, 100, 9999, 10000, 99999999, 100000000, 2**63, 2**64-1)
for idx, owner in enumerate(owners):
    h = placement(ops, owner)
    slot = h & 31
    while pages[control][slot] != 255:
        slot = (slot+1) & 31
    crossed += ((slot - (h & 31)) & 31) >= 16
    pages[control][slot] = h >> 57
    pages[control][32:] = pages[control][:16]
    pages[control-8*(slot+1)] = struct.pack("<Q", idx)
    begin = idx*stride
    pages[rows][begin+key_at:begin+key_at+20] = owner
    deep = idx == 27
    n = 71 if deep else idx % 12
    keys = sorted(hashlib.sha256(owner + bytes([i])).digest()[:20] for i in range(n))
    values = [boundaries[(idx+i) % len(boundaries)] for i in range(n)]
    ptr = 0x50000 + idx*0x10000
    if not deep:
        head = (15-idx) % 16
        wrapped += head+n > 16
        struct.pack_into("<4Q", pages[rows], begin+128, 16, ptr, head, n)
        pages[ptr] = bytearray([0xa5]*512)
        for i, (key, fee) in enumerate(zip(keys, values)):
            at = ((head+i) % 16) * 32
            pages[ptr][at:at+20] = key
            struct.pack_into("<Q", pages[ptr], at+24, fee)
    else:
        # Height two. Root separator 35, then two five-key interior nodes.
        struct.pack_into("<4Q", pages[rows], begin+128, 1 << 63, ptr, 2, n)
        def page(address, parent, edge, indices, children=()):
            buf = pages[address] = bytearray(320+8*len(children))
            struct.pack_into("<Q", buf, 0, parent)
            struct.pack_into("<HH", buf, 316, edge, len(indices))
            for i, index in enumerate(indices):
                struct.pack_into("<Q", buf, 8+i*8, values[index])
                buf[96+i*20:116+i*20] = keys[index]
            for i, child in enumerate(children):
                struct.pack_into("<Q", buf, 320+i*8, child)
        middle = [ptr+512, ptr+1024]
        page(ptr, 0, 0, [35], middle)
        for j, mid in enumerate(middle):
            children = [ptr + (3+6*j+i)*512 for i in range(6)]
            begin = 36*j
            page(mid, ptr, j, range(begin+5, begin+35, 6), children)
            for edge, child in enumerate(children):
                at = begin+6*edge
                page(child, mid, edge, range(at, at+5))
    queries.append((owner.hex(), "-", earlier["body"](keys)))
    for key, fee in zip(keys, values):
        queries.append((owner.hex(), key.hex(), unsigned(fee)))
    queries.append((owner.hex(), "00"*20, unsigned(0)))

for owner in [bytes(20), bytes([255])*20]:
    queries.append((owner.hex(), "-", b"[]"))
    queries.append((owner.hex(), "ff"*20, unsigned(0)))
out = bytearray()
for addr, image in sorted(pages.items()):
    out.extend(f"m\t{addr:x}\t{image.hex()}\n".encode())
for owner, key, expected in queries:
    out.extend(f"q\t{owner}\t{key}\t".encode() + expected + b"\n")
log(f"owners=28 misses=2 second_groups={crossed} wrapped={wrapped} tree=71 pages={len(pages)} queries={len(queries)}")
log("comparison sha256", q["sha"](out))
sys.stdout.buffer.write(out)
