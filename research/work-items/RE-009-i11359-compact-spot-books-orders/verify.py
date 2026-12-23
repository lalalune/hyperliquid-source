#!/usr/bin/env python3
"""Bind the complete #115 compact Slot 2 (spot_books) order & multi-height set reader to pinned node #115 bytes.

Static analysis and offline x86-64 interpretation only (Python stdlib plus
repo-local tools/x86_115.py; no third-party packages required):
- authenticates artifacts/node/115/hl-node (SHA-256), binds Slot 2 at +0x3ad8
  (visitor 0x5967d80 -> 0x5aba6e0 -> 0x5968690);
- verifies exact .eh_frame half-open [start, end) FDE bounds and R_X86_64_RELATIVE
  descriptors for 0x5aba080 / 0x59689e0 (272B history vector), 0x4da1060 / 0x59d7fe0
  (224B inner account map), shared 184B order core 0x52071c0, jump tables 0x7d0178
  (5-arm 0x44e6df0) and 0x7d01b4 (11-arm 0x44ea980), and multi-height BTreeSet<u64>
  0x5330270;
- executes #115 0x5aba080, 0x4da1060, and full Slot 2 0x5aba6e0 end-to-end via
  tools/x86_115.py and verifies exact 32-byte BLAKE3 reduction roots:
    * 0x5aba080: f5506f25d72e3d5b65efecc800bba2209066f86c67b4d704ecaf073b487b0134
    * 0x4da1060: 99e158bf128c0bea5adecb042fb3bba52604102bbef921adfacbefd78d7515e0
    * 0x5aba6e0: 1bc01bc22c4dc8155048591ae221368bd689023aead91de643066b4112b492f8
- verifies Rust source pins in src/hl-node/src/checkpoint_root/{spot_books,perp_dexs}.rs
  and tests/checkpoint_spot_books_orders.rs, and rejects mutation controls.
"""

import argparse
import hashlib
import struct
import subprocess
import sys
from pathlib import Path

if not __debug__:
    raise SystemExit("assertions required")

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402

BINARY = ROOT / "artifacts/node/115/hl-node"
BINARY_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BINARY_SIZE = 105_896_032

RUST_SPOT = ROOT / "src/hl-node/src/checkpoint_root/spot_books.rs"
RUST_PERP = ROOT / "src/hl-node/src/checkpoint_root/perp_dexs.rs"
RUST_TEST = ROOT / "src/hl-node/tests/checkpoint_spot_books_orders.rs"

H = X.HEAP_BASE
NICHE_NONE = 1 << 63
UNCREATED = NICHE_NONE + 1
ALLOC_SLOT = 0x64DF480
FREE_SLOT = 0x64DF4A0
OOM_SLOT = 0x64DF498
MEMCPY_SLOT = 0x64DF508
GROW_SLOT = 0x64E4D40
DROP_FN = 0x41C70D0

PINNED_HISTORY_ROOT = "f5506f25d72e3d5b65efecc800bba2209066f86c67b4d704ecaf073b487b0134"
PINNED_INNER_MAP_ROOT = "99e158bf128c0bea5adecb042fb3bba52604102bbef921adfacbefd78d7515e0"
PINNED_SLOT2_FULL_ROOT = "1bc01bc22c4dc8155048591ae221368bd689023aead91de643066b4112b492f8"

# Exact half-open [start, end) .eh_frame FDE ranges for the newly closed graph.
FDE_RANGES = {
    0x141B3C0: 0x141B469,
    0x150D5B0: 0x150D63D,
    0x37166A0: 0x3716705,
    0x37B9710: 0x37B979D,
    0x3D69080: 0x3D69212,
    0x3D6A730: 0x3D6A8D0,
    0x4303B70: 0x4303B76,
    0x43D1450: 0x43D1520,
    0x43D1610: 0x43D165D,
    0x44E6DF0: 0x44E6FE5,
    0x44E9D30: 0x44E9DB6,
    0x44EA980: 0x44EADDE,
    0x4514AF0: 0x4514B66,
    0x4D3EE20: 0x4D3EF2D,
    0x4D3EF30: 0x4D3F041,
    0x4D3F170: 0x4D3F282,
    0x4D3F290: 0x4D3F39D,
    0x4D3F4B0: 0x4D3F5C0,
    0x4D3F6E0: 0x4D3F7ED,
    0x5206DA0: 0x5206E19,
    0x5206E20: 0x5207131,
    0x5207140: 0x52071B2,
    0x52071C0: 0x5207397,
    0x5330270: 0x53306A5,
    0x5968980: 0x59689D1,
    0x59689E0: 0x5968B5C,
    0x59D7FE0: 0x59D815A,
    0x59DCD10: 0x59DCD65,
    0x59DCD70: 0x59DCE30,
    0x5AAD470: 0x5AAD4BD,
    0x5AAD4C0: 0x5AAD625,
    0x5AB10B0: 0x5AB11FC,
    0x5ABA080: 0x5ABA293,
    0x5ABA6E0: 0x5ABA8F3,
}

# Descriptors: va -> (size, align, visit, create)
DESCRIPTORS = {
    0x646A0C0: (20, 1, 0x41F8050, 0x43025F0),
    0x646A200: (8, 8, 0x4303B70, 0x4303710),
    0x646A3D0: (24, 8, 0x3D69080, 0x3D66DE0),
    0x647A290: (32, 8, 0x37166A0, 0x35C3F40),
    0x647A4C0: (8, 8, 0x3916030, 0x3916020),
    0x648D0D8: (24, 8, 0x3D6A730, 0x3D66DE0),
    0x648D100: (16, 8, 0x4514AF0, 0x45127D0),
    0x648D218: (8, 8, 0x3916030, 0x3916020),
    0x649CA38: (216, 8, 0x59D7FE0, 0x59D7F80),
    0x64A3BA8: (16, 8, 0x4D3ED00, 0x4D3E540),
    0x64A3C48: (1, 1, 0x1419D40, 0x14193F0),
    0x64A3C70: (8, 8, 0x58295F0, 0x58294F0),
    0x64A3C98: (8, 4, 0x4D3F170, 0x4D3E6D0),
    0x64A3CC0: (20, 1, 0x41F8050, 0x43025F0),
    0x64A3CE8: (1, 1, 0x4D3EE20, 0x4D3E5E0),
    0x64A3D10: (184, 8, 0x52071C0, 0x5207140),
    0x64A3D38: (8, 8, 0x3916030, 0x3916020),
    0x64A3D60: (8, 8, 0x14199B0, 0x14196D0),
    0x64A3D88: (16, 8, 0x4D3F4B0, 0x4D3E540),
    0x64A3DB0: (56, 8, 0x44E9D30, 0x43D2990),
    0x64A3DD8: (16, 8, 0x44EA980, 0x43D1610),
    0x64A3E00: (17, 1, 0x4D3EF30, 0x4D3E720),
    0x64A3E28: (56, 8, 0x4D3F6E0, 0x4D3E590),
    0x64A3E50: (1, 1, 0x150D5B0, 0x150D560),
    0x64A3E78: (8, 8, 0x5829540, 0x58294F0),
    0x64B6CF0: (24, 8, 0x5ABA080, 0x5AB9DC0),
    0x64B6EA0: (24, 8, 0x5330270, 0x5330220),
    0x64B6EF0: (32, 8, 0x4DA1060, 0x4D9DB00),
    0x64B6FE0: (8, 8, 0x4D3F290, 0x4D3E630),
    0x64B7008: (184, 8, 0x52071C0, 0x5207140),
    0x64B7030: (16, 8, 0x5AB10B0, 0x5AB1050),
    0x64BAB58: (1, 1, 0x1419D40, 0x14193F0),
    0x64BAB80: (8, 8, 0x5829540, 0x58294F0),
    0x64BABA8: (1, 1, 0x43D1450, 0x43D1400),
    0x64BB2D8: (272, 8, 0x59689E0, 0x5968980),
}

# Pure-Python BLAKE3 (stdlib-only)
_IV = (
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
)
_MSG_PERM = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)
_CHUNK_START, _CHUNK_END, _PARENT, _ROOT = 1, 2, 4, 8


def _rotr32(x, n):
    return ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF


def _g(s, a, b, c, d, mx, my):
    s[a] = (s[a] + s[b] + mx) & 0xFFFFFFFF
    s[d] = _rotr32(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] = _rotr32(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b] + my) & 0xFFFFFFFF
    s[d] = _rotr32(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] = _rotr32(s[b] ^ s[c], 7)


def _compress(cv, block, counter, block_len, flags):
    m = list(struct.unpack("<16I", block))
    s = [
        cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7],
        _IV[0], _IV[1], _IV[2], _IV[3],
        counter & 0xFFFFFFFF, (counter >> 32) & 0xFFFFFFFF, block_len, flags,
    ]
    for r in range(7):
        _g(s, 0, 4, 8, 12, m[0], m[1])
        _g(s, 1, 5, 9, 13, m[2], m[3])
        _g(s, 2, 6, 10, 14, m[4], m[5])
        _g(s, 3, 7, 11, 15, m[6], m[7])
        _g(s, 0, 5, 10, 15, m[8], m[9])
        _g(s, 1, 6, 11, 12, m[10], m[11])
        _g(s, 2, 7, 8, 13, m[12], m[13])
        _g(s, 3, 4, 9, 14, m[14], m[15])
        if r < 6:
            m = [m[i] for i in _MSG_PERM]
    for i in range(8):
        s[i] ^= s[i + 8]
        s[i + 8] ^= cv[i]
    return s


def blake3(data: bytes) -> bytes:
    cv_stack = []
    pos = 0
    chunk_idx = 0
    n = len(data)
    while True:
        chunk = data[pos:pos + 1024]
        pos += len(chunk)
        is_last = pos >= n
        cv = list(_IV)
        if not chunk:
            fl = _CHUNK_START | _CHUNK_END | (_ROOT if is_last and not cv_stack else 0)
            out = _compress(cv, b"\x00" * 64, chunk_idx, 0, fl)
            if is_last and not cv_stack:
                return struct.pack("<8I", *out[:8])
            cv = out[:8]
        else:
            bpos = 0
            while bpos < len(chunk):
                blk = chunk[bpos:bpos + 64]
                fl = 0
                if bpos == 0:
                    fl |= _CHUNK_START
                if bpos + 64 >= len(chunk):
                    fl |= _CHUNK_END
                    if is_last and not cv_stack:
                        fl |= _ROOT
                out = _compress(cv, blk.ljust(64, b"\x00"), chunk_idx, len(blk), fl)
                if fl & _ROOT:
                    return struct.pack("<8I", *out[:8])
                cv = out[:8]
                bpos += 64
        chunk_idx += 1
        if is_last:
            while len(cv_stack) > 1:
                left = cv_stack.pop()
                cv = _compress(_IV, struct.pack("<8I8I", *left, *cv), 0, 64, _PARENT)[:8]
            left = cv_stack.pop()
            out = _compress(_IV, struct.pack("<8I8I", *left, *cv), 0, 64, _PARENT | _ROOT)
            return struct.pack("<8I", *out[:8])
        total = chunk_idx
        while (total & 1) == 0:
            left = cv_stack.pop()
            cv = _compress(_IV, struct.pack("<8I8I", *left, *cv), 0, 64, _PARENT)[:8]
            total >>= 1
        cv_stack.append(cv)


def encode_reduction_tree(rows):
    out = bytearray()
    n = len(rows)
    if n < 16:
        out.append(0x90 | n)
    else:
        out.extend(struct.pack(">BH", 0xDC, n))
    for idx, val in rows:
        out.append(0x92)
        out.append(idx)
        if isinstance(val, bytes):
            out.extend(b"\xd9\x420x" + blake3(val).hex().encode("ascii"))
        else:
            out.extend(encode_reduction_tree(val))
    return bytes(out)


def read_va(xi, va, n):
    off = xi.offset(va)
    return xi.blob[off:off + n]


def exec_visitor(xi, create_va, visit_va, obj_va, heap_init, patches=None):
    rel = xi.relative()
    m = X.Machine(xi, patches)
    deny = set()

    class AllowAll:
        def __contains__(self, x):
            return x not in deny

    m.real = AllowAll()
    m.step_limit = 5_000_000
    m.memory.reset(0x800000)
    arena = [H + 0x200000]

    def bump(size):
        p = arena[0]
        arena[0] = (p + max(size, 16) + 15) & ~15
        return p

    for va, target in rel.items():
        if 0x63F0000 <= va < 0x6600000:
            m.memory.statics[va] = target

    def malloc_hook(cpu):
        cpu.regs[X.RAX] = bump(cpu.regs[X.RDI])

    def free_hook(cpu):
        pass

    def oom_hook(cpu):
        raise X.Halt("oom")

    def memcpy_hook(cpu):
        dst, src, n = cpu.regs[X.RDI], cpu.regs[X.RSI], cpu.regs[X.RDX]
        if n:
            m.memory.put_bytes(dst, m.memory.bytes_at(src, n))
        cpu.regs[X.RAX] = dst

    def grow_vec_hook(cpu):
        vec = cpu.regs[X.RDI]
        old_cap, old_ptr, old_len = (
            m.memory.read(vec, 8),
            m.memory.read(vec + 8, 8),
            m.memory.read(vec + 16, 8),
        )
        new_cap = max(4, old_cap * 2)
        new_ptr = bump(new_cap * 16)
        if old_len:
            m.memory.put_bytes(new_ptr, m.memory.bytes_at(old_ptr, old_len * 16))
        m.memory.write(vec, 8, new_cap)
        m.memory.write(vec + 8, 8, new_ptr)

    def leaf_extend_hook(cpu):
        vec, src, n = cpu.regs[X.RDI], cpu.regs[X.RSI], cpu.regs[X.RDX]
        cap, buf, ln = (
            m.memory.read(vec, 8),
            m.memory.read(vec + 8, 8),
            m.memory.read(vec + 16, 8),
        )
        if ln + n > cap:
            new_cap = max(cap * 2, ln + n + 64)
            new_buf = bump(new_cap)
            if ln:
                m.memory.put_bytes(new_buf, m.memory.bytes_at(buf, ln))
            buf = new_buf
            m.memory.write(vec, 8, new_cap)
            m.memory.write(vec + 8, 8, buf)
        if n:
            m.memory.put_bytes(buf + ln, m.memory.bytes_at(src, n))
        m.memory.write(vec + 16, 8, ln + n)
        cpu.regs[X.RAX] = 0

    def drop_hook(cpu):
        tag = m.memory.read(cpu.regs[X.RDI], 8)
        assert tag == UNCREATED, f"dropped non-placeholder: {tag:#x}"

    def make_leaf_hook(cpu):
        out = cpu.regs[X.RDI]
        vec = bump(24)
        buf = bump(4096)
        m.memory.write(vec, 8, 4096)
        m.memory.write(vec + 8, 8, buf)
        m.memory.write(vec + 16, 8, 0)
        m.memory.write(out, 8, NICHE_NONE)
        m.memory.write(out + 8, 8, vec)
        m.memory.write(out + 16, 8, 0)
        cpu.regs[X.RAX] = out

    m.memory.statics[MEMCPY_SLOT] = 0x7200000000
    m.slots[rel[ALLOC_SLOT]] = malloc_hook
    m.slots[rel[FREE_SLOT]] = free_hook
    m.slots[rel[OOM_SLOT]] = oom_hook
    m.slots[0x7200000000] = memcpy_hook
    m.slots[rel[GROW_SLOT]] = grow_vec_hook
    m.slots[rel[0x64DF4A8]] = leaf_extend_hook
    m.calls[DROP_FN] = drop_hook
    for lc in (
        0x14193F0, 0x14196D0, 0x141A020, 0x141A250, 0x141B3B0, 0x141B600,
        0x141B700, 0x141BA70, 0x3916020, 0x43025F0, 0x4303710, 0x4305820, 0x457D470,
    ):
        m.slots[lc] = make_leaf_hook
        m.calls[lc] = make_leaf_hook
        deny.add(lc)
    for fn in (rel[ALLOC_SLOT], rel[FREE_SLOT], rel[OOM_SLOT], rel[GROW_SLOT], rel[0x64DF4A8], DROP_FN):
        deny.add(fn)

    for addr, data in heap_init.items():
        m.memory.put_bytes(addr, data)

    dest = bump(24)
    m.run(create_va, {X.RDI: dest, X.RSI: obj_va})
    m.run(visit_va, {X.RDI: obj_va, X.RSI: dest})
    ret = m.regs[X.RAX] & 0xFF

    def read_node(ptr):
        tag = m.memory.read(ptr, 8)
        if tag == UNCREATED:
            return None
        if tag == NICHE_NONE:
            vec = m.memory.read(ptr + 8, 8)
            buf = m.memory.read(vec + 8, 8)
            ln = m.memory.read(vec + 16, 8)
            return m.memory.bytes_at(buf, ln)
        arr = m.memory.read(ptr + 8, 8)
        cnt = m.memory.read(ptr + 16, 8)
        rows = []
        for i in range(cnt):
            child = read_node(arr + i * 24)
            if child is not None:
                rows.append((i, child))
        return rows

    return ret, read_node(dest), m.steps


def build_order_core(
    base_addr, heap, *, opt0_some=True, flag=1, vec_u64=(101, 102),
    opt_a=201, opt_b=None, tif_tag=9, tif_val=301, cloid=bytes(range(1, 17)),
    builder=True, side=1, sz=900, px=500,
):
    buf = bytearray(184)
    if opt0_some:
        struct.pack_into("<I", buf, 0x00, 1)
        struct.pack_into("<Q", buf, 0x08, 777)
    if opt_a is not None:
        struct.pack_into("<I", buf, 0x10, 1)
        struct.pack_into("<Q", buf, 0x18, opt_a)
    if opt_b is not None:
        struct.pack_into("<I", buf, 0x20, 1)
        struct.pack_into("<Q", buf, 0x28, opt_b)
    if vec_u64:
        vp = base_addr + 0x1000
        heap[vp] = b"".join(struct.pack("<Q", x) for x in vec_u64)
        struct.pack_into("<QQQ", buf, 0x30, len(vec_u64), vp, len(vec_u64))
    struct.pack_into("<Q", buf, 0x48, tif_tag)
    struct.pack_into("<Q", buf, 0x50, tif_val)
    if builder:
        bp = base_addr + 0x2000
        item = bytearray(32)
        struct.pack_into("<Q", item, 0, 888)
        item[8:28] = bytes([0xBB] * 20)
        heap[bp] = bytes(item)
        struct.pack_into("<QQQ", buf, 0x58, 1, bp, 1)
        struct.pack_into("<Q", buf, 0x70, 999)
        buf[0x78:0x8C] = bytes([0xAA] * 20)
    else:
        struct.pack_into("<Q", buf, 0x58, NICHE_NONE)
    struct.pack_into("<Q", buf, 0x90, sz)
    struct.pack_into("<Q", buf, 0x98, px)
    buf[0xA0] = flag
    if cloid is not None:
        buf[0xA1] = 1
        buf[0xA2:0xB2] = cloid
    buf[0xB2] = side
    return bytes(buf)


def build_slot2_fixture():
    heap = {}
    slot2_hdr = H + 0x100
    book_va = H + 0x1000
    book = bytearray(288)

    elems_va = H + 0x2000
    e0 = bytearray(272)
    struct.pack_into("<I", e0, 0, 2)
    struct.pack_into("<Q", e0, 8, 0x1122334455667788)

    e1 = bytearray(272)
    struct.pack_into("<I", e1, 0, 1)
    struct.pack_into("<Q", e1, 8, 42)
    e1[0x20:0xD8] = build_order_core(H + 0x10000, heap)
    struct.pack_into("<I", e1, 0xD8, 1)
    struct.pack_into("<I", e1, 0xDC, 0x12345678)
    struct.pack_into("<Q", e1, 0xE0, 501)
    struct.pack_into("<Q", e1, 0xE8, 502)
    struct.pack_into("<Q", e1, 0xF0, 503)
    e1[0xF8:0x10C] = bytes([0xCC] * 20)
    e1[0x10C] = 1
    e1[0x10D] = 3
    heap[elems_va] = bytes(e0) + bytes(e1)
    struct.pack_into("<QQQ", book, 128, 2, elems_va, 2)

    acct_va = H + 0x3000
    acct = bytearray(112)
    acct[0:20] = bytes([0x32] * 20)

    inner_rows_va = H + 0x4000
    r0 = bytearray(224)
    struct.pack_into("<Q", r0, 0, 10)
    struct.pack_into("<I", r0, 8, 2)
    r0[16:16 + 184] = build_order_core(
        H + 0x20000, heap, opt0_some=False, opt_a=None, opt_b=202,
        tif_tag=4, builder=False, cloid=None, side=0,
    )
    struct.pack_into("<Q", r0, 16 + 0xB8, 601)
    r0[16 + 0xC0] = 1
    r0[16 + 0xC1] = 1

    r1 = bytearray(224)
    struct.pack_into("<Q", r1, 0, 20)
    r1[8:8 + 184] = build_order_core(H + 0x30000, heap, opt0_some=True)
    struct.pack_into("<I", r1, 8 + 0xB8, 1)
    struct.pack_into("<Q", r1, 8 + 0xC0, 701)
    struct.pack_into("<Q", r1, 8 + 0xC8, 702)
    struct.pack_into("<Q", r1, 8 + 0xD0, 0)
    heap[inner_rows_va] = bytes(r0) + bytes(r1)
    struct.pack_into("<QQQQ", acct, 56, 2, inner_rows_va, 0, 2)

    root_node_va, leaf_l_va, leaf_r_va = H + 0x5000, H + 0x5200, H + 0x5400
    leaf_l = bytearray(0x68)
    struct.pack_into("<Q", leaf_l, 0, root_node_va)
    struct.pack_into("<Q", leaf_l, 8, 100)
    struct.pack_into("<HH", leaf_l, 0x60, 0, 1)
    leaf_r = bytearray(0x68)
    struct.pack_into("<Q", leaf_r, 0, root_node_va)
    struct.pack_into("<Q", leaf_r, 8, 300)
    struct.pack_into("<HH", leaf_r, 0x60, 1, 1)
    root_node = bytearray(0x78)
    struct.pack_into("<Q", root_node, 8, 200)
    struct.pack_into("<HH", root_node, 0x60, 0, 1)
    struct.pack_into("<QQ", root_node, 0x68, leaf_l_va, leaf_r_va)
    heap[root_node_va] = bytes(root_node)
    heap[leaf_l_va] = bytes(leaf_l)
    heap[leaf_r_va] = bytes(leaf_r)
    struct.pack_into("<QQQ", acct, 88, root_node_va, 1, 3)

    heap[acct_va] = bytes(acct)
    struct.pack_into("<QQQQ", book, 232, 1, acct_va, 0, 1)
    heap[book_va] = bytes(book)
    heap[slot2_hdr] = struct.pack("<QQQ", 1, book_va, 1)
    return slot2_hdr, book_va + 128, acct_va + 56, heap


def check_static(xi, rel_override=None):
    rel = dict(xi.relative())
    if rel_override:
        rel.update(rel_override)
    fails = []
    for va, end in FDE_RANGES.items():
        s, e = xi.fde(va)
        if (s, e) != (va, end):
            fails.append(f"FDE {va:#x}: got ({s:#x},{e:#x}) expected ({va:#x},{end:#x})")
    for va, (sz, al, visit, create) in DESCRIPTORS.items():
        got_sz = struct.unpack("<Q", read_va(xi, va + 8, 8))[0]
        got_al = struct.unpack("<Q", read_va(xi, va + 16, 8))[0]
        got_v = rel.get(va + 24)
        got_c = rel.get(va + 32)
        if (got_sz, got_al, got_v, got_c) != (sz, al, visit, create):
            fails.append(f"desc {va:#x}: mismatch {(got_sz, got_al, got_v, got_c)}")
    # Jump tables: 0x7d0178 (5 arms, 0x44e6df0) and 0x7d01b4 (11 arms, 0x44ea980)
    for jt_va, arity, rsp_off in ((0x7D0178, 5, 0), (0x7D01B4, 11, 8)):
        for tag in range(arity):
            disp = struct.unpack("<i", read_va(xi, jt_va + tag * 4, 4))[0]
            target = jt_va + disp
            ins = X.decode(lambda a, n: read_va(xi, a, n), target)
            if tag == 9 and jt_va == 0x7D01B4:
                if ins.op != "add":
                    fails.append(f"jt {jt_va:#x} arm 9 unexpected op {ins.op}")
            elif not (ins.op == "mov" and ins.a == ("m", X.RSP, None, 1, rsp_off, False) and ins.b == ("i", tag)):
                fails.append(f"jt {jt_va:#x} arm {tag} -> {target:#x}: {ins.op} {ins.a} {ins.b}")
    return fails


def check_rust(spot_text=None, perp_text=None, test_text=None):
    spot_text = RUST_SPOT.read_text() if spot_text is None else spot_text
    perp_text = RUST_PERP.read_text() if perp_text is None else perp_text
    test_text = RUST_TEST.read_text() if test_text is None else test_text
    fails = []
    for needle in (
        "fn order_core(", "fn history_entries(", "fn inner_account_values(",
        "pub(super) fn u64_set_rows(", "0..=8 | 10 =>", "NICHE_NONE",
    ):
        if needle not in spot_text:
            fails.append(f"spot_books.rs missing {needle!r}")
    if "u64_set_rows(rows, 336, inputs)" not in perp_text:
        fails.append("perp_dexs.rs missing u64_set_rows(rows, 336, inputs)")
    if PINNED_SLOT2_FULL_ROOT not in test_text:
        fails.append("tests/checkpoint_spot_books_orders.rs missing pinned Slot 2 BLAKE3 root")
    return fails


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--cargo", action="store_true")
    args = ap.parse_args()

    blob = BINARY.read_bytes()
    assert len(blob) == BINARY_SIZE, len(blob)
    sha = hashlib.sha256(blob).hexdigest()
    assert sha == BINARY_SHA256, sha
    print(f"[ok] authenticated {BINARY.name}: {len(blob)} bytes sha256={sha}")

    xi = X.Image(blob)
    fails = check_static(xi)
    assert not fails, fails
    print(f"[ok] static pins: {len(FDE_RANGES)} FDEs, {len(DESCRIPTORS)} descriptors, 2 jump tables (5+11 arms)")

    slot2_hdr, hist_hdr, inner_hdr, heap = build_slot2_fixture()
    rel = xi.relative()
    ret_h, tree_h, steps_h = exec_visitor(xi, rel[0x64B6CF0 + 32], 0x5ABA080, hist_hdr, heap)
    assert ret_h == 4
    root_h = blake3(encode_reduction_tree(tree_h)).hex()
    assert root_h == PINNED_HISTORY_ROOT, root_h
    print(f"[ok] #115 exec 0x5aba080 (272B history vec): {steps_h} steps, blake3={root_h}")

    ret_m, tree_m, steps_m = exec_visitor(xi, rel[0x64B6EF0 + 32], 0x4DA1060, inner_hdr, heap)
    assert ret_m == 4
    root_m = blake3(encode_reduction_tree(tree_m)).hex()
    assert root_m == PINNED_INNER_MAP_ROOT, root_m
    print(f"[ok] #115 exec 0x4da1060 (224B inner map): {steps_m} steps, blake3={root_m}")

    ret_f, tree_f, steps_f = exec_visitor(xi, 0x3D66DE0, 0x5ABA6E0, slot2_hdr, heap)
    assert ret_f == 4
    root_f = blake3(encode_reduction_tree(tree_f)).hex()
    assert root_f == PINNED_SLOT2_FULL_ROOT, root_f
    print(f"[ok] #115 exec 0x5aba6e0 (full Slot 2): {steps_f} steps, blake3={root_f}")

    rfails = check_rust()
    assert not rfails, rfails
    print("[ok] Rust source and test root pins verified")

    # Non-vacuous mutation controls (6 relocation + 3 executed ELF + 4 Rust)
    controls = 0
    for va in (0x64BB2D8, 0x649CA38, 0x64A3D10, 0x64B7008, 0x64B6CF0, 0x64B6EF0):
        assert check_static(xi, {va + 24: 0x14199B0}), f"reloc control {va:#x}"
        controls += 1

    # Perturb #115 tag constants in 0x59689e0 (tag 0 -> 5 at 0x5968a04), 0x59d7fe0 (tag 0 -> 5 at 0x59d8004), and 0x5ab10b0 (cmp 1 -> 2 at 0x5ab10cd)
    for va, old_b, new_b in ((0x5968A04, 0, 5), (0x59D8004, 0, 5), (0x5AB10CD, 1, 2)):
        assert read_va(xi, va, 1)[0] == old_b, (hex(va), read_va(xi, va, 1)[0])
        r2, t2, _ = exec_visitor(xi, 0x3D66DE0, 0x5ABA6E0, slot2_hdr, heap, patches={va: new_b})
        assert r2 == 4 and blake3(encode_reduction_tree(t2)).hex() != PINNED_SLOT2_FULL_ROOT
        controls += 1

    spot_src = RUST_SPOT.read_text()
    perp_src = RUST_PERP.read_text()
    test_src = RUST_TEST.read_text()
    assert check_rust(spot_text=spot_src.replace("fn order_core(", "fn order_bad("))
    assert check_rust(perp_text=perp_src.replace("u64_set_rows(rows, 336, inputs)", "None"))
    assert check_rust(test_text=test_src.replace(PINNED_SLOT2_FULL_ROOT[:8], "00000000"))
    assert check_rust(test_text=test_src.replace(PINNED_SLOT2_FULL_ROOT[-8:], "ffffffff"))
    controls += 4
    print(f"[ok] rejected {controls}/{controls} mutation controls")

    if args.cargo:
        subprocess.run(
            [
                "cargo", "+1.95.0", "test", "--offline", "--locked",
                "--manifest-path", str(ROOT / "src/hl-node/Cargo.toml"),
                "--test", "checkpoint_spot_books_orders",
                "--test", "checkpoint_root",
            ],
            cwd=ROOT, check=True,
        )


if __name__ == "__main__":
    main()
