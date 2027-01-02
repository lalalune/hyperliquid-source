"""#3921 approvedBuilders, static Linux node #115. No captured execution."""
import contextlib
import hashlib
import io
from pathlib import Path
import runpy
import struct
import sys


def log(*args):
    print(*args, file=sys.stderr)


# Recheck the complete 55-variant map before extending this specific reader.
root = Path("research/work-items/RE-001-node115-integration-20261217/info-query-links")
routes, checked = io.StringIO(), io.StringIO()
with contextlib.redirect_stdout(routes), contextlib.redirect_stderr(checked):
    q = runpy.run_path(str(root / "verify.py"))
if not (routes.getvalue() == (root / "routes.tsv").read_text()):
    raise AssertionError()
if not (checked.getvalue() == (root / "verified.txt").read_text()):
    raise AssertionError()
route, = [r for r in q["rows"] if r[1] == "approvedBuilders"]
if not ((int(route[0]), route[2], route[21], int(route[24]), route[28]) == (
    50, 0x2975885, 0x2a4e390, 52, 0x2ef6f80)):
    raise AssertionError()
log(next(line for line in checked.getvalue().splitlines() if line.startswith("node115 sha256=")))
log("replayed info-query-links", q["sha"](routes.getvalue().encode()))
log(next(line for line in routes.getvalue().splitlines() if "\tapprovedBuilders\t" in line))

# Each line lists an indexed FDE followed by selected instruction starts.
sites = """273bf30 273c0e7 273c0f6 273c0fc 273c10a 273c10e 273c118 273c120
29738e0 2975888 2975892 29758a5 29758aa
2a4e390 2a4e3a7 2a4e3b1 2a4e4c4 2a4e4c9 2a4e4d5 2a4e4da 2a4e66a 2a4e66f 2a4e67b 2a4e680
2ef4050 2ef4058 2ef405f 2ef4062 2ef406a 2ef406c 2ef4076 2ef4079 2ef407b 2ef4090 2ef4097 2ef40a8 2ef40b0 2ef40b9 2ef40c7 2ef40d3 2ef40e9 2ef40ef 2ef40f2 2ef4104 2ef410b 2ef4112 2ef4119 2ef4120 2ef415f 2ef4169
2eeae10 2eeae1e 2eeae2e 2eeae3f 2eeae55 2eeb074 2eeb07c 2eeb08e 2eeb0a6
2ee54f0 2ee5507 2ee551d 2ee553b 2ee554f 2ee555d 2ee5564 2ee569f 2ee56a3 2ee56bf 2ee56e0 2ee5703 2ee5711 2ee571b
2f07b70 2f07bc0 2f07c37 2f07c5f 2f07c7b 2f07d11 2f07d15 2f07d19
2a43d70 2a43f89 2a43f97 2a441f7 2a44201 2a44264
24c65e0 24c6691 24c66b6 24c66bf 24c66c7 24c6746 24c674f 24c675b
2ef6f80 2ef6fd1 2ef7268
2eb1d90 2eb1da0 2eb1da4 2eb1dbc 2eb1dca 2eb1de4 2eb1de9 2eb1df4 2eb1e0a 2eb1e35 2eb1e56 2eb1e64 2eb1e69 2eb1ea3
2ede1b0 2ede1bd 2ede1c0 2ede1da 2ede1eb 2ede1fd
2eabb50 2eabb62 2eabb77 2eabb84 2eabb89 2eabba6 2eabbaa"""
ins = {}
rip, read, rel = q["rip"], q["read"], q["rel"]
for line in sites.splitlines():
    frame, *pcs = [int(x, 16) for x in line.split()]
    by_pc = q["lookup"](frame)
    end, digest = q["frames"][frame]
    log(f"FDE 0x{frame:x}..0x{end:x} {digest}")
    for pc in pcs:
        i = ins[pc] = by_pc[pc]
        ref = rip(i)
        target = f" va={ref:#x}" if ref is not None else ""
        if ref in rel:
            target += f" ->{rel[ref]:#x}"
        log(f"{pc:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}{target}")


def imm(pc):
    op = ins[pc].operands[-1]
    if not (op.type == q["X86_OP_IMM"]):
        raise AssertionError()
    return op.imm


def disp(pc):
    op = ins[pc].operands[-1]
    if not (op.type == q["X86_OP_MEM"]):
        raise AssertionError()
    return op.mem.disp


def literal(pc, length):
    return read(".rodata", rip(ins[pc]), length)


if not (literal(0x273c0e7, imm(0x273c0f6)) == b"approvedBuilders"):
    raise AssertionError()
if not (literal(0x273c10e, imm(0x273c118)) == b"user"):
    raise AssertionError()
for pc, dest in ((0x2a4e4da, 0x2ef4050), (0x2a4e680, 0x2ef4050), (0x2ede1c0, 0x2eabb50)):
    if not (ins[pc].mnemonic == "call" and rel[rip(ins[pc])] == dest):
        raise AssertionError()
for pc, dest in ((0x2ef4062, 0x2eeae10), (0x2ef415f, 0x2ee54f0),
                 (0x2ee554f, 0x2f07b70), (0x2ee5703, 0x2f07b70),
                 (0x2a44201, 0x24c65e0), (0x2a44264, 0x24c65e0),
                 (0x2ef6fd1, 0x2eb1d90), (0x2eb1df4, 0x2ede1b0), (0x2eb1e64, 0x2ede1b0)):
    if not (q["direct"](ins[pc]) == dest):
        raise AssertionError()
if not (imm(0x2ef406a) == 0x2ef40a8):
    raise AssertionError()
if not ([imm(a) for a in (0x2ef40a8, 0x2ef40b0, 0x2ef40b9)] == [0, 1, 0]):
    raise AssertionError()
if not (disp(0x2eeae2e) == disp(0x2eeb07c) == 0xe8):
    raise AssertionError()
if not (disp(0x2eeae3f) == disp(0x2eeb08e) == 0xf8):
    raise AssertionError()
if not (imm(0x2eeae55) == imm(0x2eeb0a6) == 0xffff):
    raise AssertionError()

# Resolve the comparison symbol from the ELF, independently of readelf output.
got = rip(ins[0x24c6691])
if not (got == rip(ins[0x24c674f]) == rip(ins[0x2a43f97])):
    raise AssertionError()
rela = q["by_name"][".rela.dyn"]
info, = [info for addr, info, _ in struct.iter_unpack(
    "<QQq", read(".rela.dyn", rela["address"], rela["size"])) if addr == got]
dynsym = q["by_name"][".dynsym"]["address"]
dynstr = q["by_name"][".dynstr"]["address"]
name = int.from_bytes(read(".dynsym", dynsym + (info >> 32)*24, 4), "little")
if not (read(".dynstr", dynstr + name, 7) == b"memcmp\x00"):
    raise AssertionError()
log(f"comparison symbol {got:#x} memcmp")

width = imm(0x2eb1de9)
stride = disp(0x2ee553b)
if not (width == imm(0x2eb1e56) == imm(0x2ee569f) == imm(0x2eb1e0a) == imm(0x2eb1e69) == 20):
    raise AssertionError()
if not (imm(0x2a43f89) == imm(0x24c66b6) == imm(0x24c6746) == width):
    raise AssertionError()
if not (stride == disp(0x2ee56e0) == 1 << imm(0x2ef410b) == 1 << imm(0x2ef4112) == 1 << imm(0x2ef4119) == 32):
    raise AssertionError()
if not (all(ins[a].operands[1].size == 16 for a in (0x2ee5564, 0x2ee571b))):
    raise AssertionError()
if not (all(ins[a].operands[1].size == 4 and disp(a) == 16 for a in (0x2ee555d, 0x2ee5711))):
    raise AssertionError()
length_at, keys_at = disp(0x2f07c37), imm(0x2f07d19)
if not ((length_at, keys_at) == (0x13e, 0x60)):
    raise AssertionError()
if not ((1 + ins[0x2f07d11].operands[1].mem.scale) * ins[0x2f07d15].operands[1].mem.scale == width):
    raise AssertionError()
if not (imm(0x2ef7268) == 200):
    raise AssertionError()
if not (imm(0x2eb1de4) == 2*width + 2):
    raise AssertionError()
prefix = imm(0x2eabb62).to_bytes(2, "little")
alphabet = literal(0x2eabb89, 16)
if not (alphabet == literal(0x2eabbaa, 16) == b"0123456789abcdef" and prefix == b"0x"):
    raise AssertionError()
shift, mask = imm(0x2eabb77), imm(0x2eabba6)
if not ((shift, mask) == (4, 15) and ins[0x2ede1bd].mnemonic == "xor"):
    raise AssertionError()
left, comma, right, quote = [bytes([imm(a)]) for a in (0x2eb1dbc, 0x2eb1e35, 0x2eb1ea3, 0x2ede1da)]
if not (quote == bytes([imm(0x2ede1fd)]) and left + comma + right + quote == b'[,]"'):
    raise AssertionError()


def body(keys):
    # Key bytes are copied in iterator order. No sorting or deduplication here.
    def field(key):
        if not (len(key) == width):
            raise AssertionError()
        chars = bytes(alphabet[n] for b in key for n in (b >> shift, b & mask))
        return quote + prefix + chars + quote
    return left + comma.join(map(field, keys)) + right


def ring(keys, head, cap, poison):
    # Generate a valid compact state, split at the end of the allocation.
    buf = bytearray([poison] * (stride * cap))
    for n, key in enumerate(keys):
        pos = ((head+n) % cap)*stride
        buf[pos:pos+width] = key
    end = head + len(keys)
    slots = list(range(head, min(cap, end))) + list(range(0, max(0, end-cap)))
    return [buf[p*stride:p*stride+width] for p in slots]


def leaf(keys, poison):
    buf = bytearray([poison] * 0x140)
    buf[keys_at:keys_at+len(keys)*width] = b"".join(keys)
    struct.pack_into("<H", buf, length_at, len(keys))
    count, = struct.unpack_from("<H", buf, length_at)
    return [buf[p:p+width] for p in range(keys_at, keys_at+count*width, width)]


out = bytearray()
nring = nleaf = nkeys = 0
for case in range(21):
    owner = bytearray([0x11] * width)
    if case:
        owner[case-1] ^= 1
    keys = [hashlib.sha256(bytes(owner) + bytes([i])).digest()[:width] for i in range(case % 11)]
    if len(keys) == 10:
        keys[:3] = [bytes(width), bytes(width-1) + b"\xab", bytes([255])*width]
    keys.sort()
    if not (len(set(keys)) == len(keys)):
        raise AssertionError()
    nkeys += len(keys)
    want = body(keys)
    for fill in (0x00, 0xa5, 0xff):
        if not (body(leaf(keys, fill)) == want):
            raise AssertionError()
        nleaf += 1
        for cap in (10, 13):
            for head in range(cap):
                if not (body(ring(keys, head, cap, fill)) == want):
                    raise AssertionError()
                nring += 1
    if keys:
        for byte in range(width):
            altered = bytearray(keys[0])
            altered[byte] ^= 1
            if not (body([altered, *keys[1:]]) != want):
                raise AssertionError()
        if len(keys) > 1:
            if not (body(keys[::-1]) != want):
                raise AssertionError()
    out.extend(owner.hex().encode() + b"\t" + (b",".join(k.hex().encode() for k in keys) or b"-") + b"\t" + want + b"\n")
log(f"owners=21 keys={nkeys} ring_views={nring} leaf_views={nleaf} fills=3 expected_sha256={q['sha'](out)}")
sys.stdout.buffer.write(out)
