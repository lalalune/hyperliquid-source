#!/usr/bin/env python3
"""Live #115 x86_115.py differential emulation of z_forks/hyper-fork's +31-line custom patch.

Static only — authenticated artifacts/node/115/hl-node is interpreted by tools/x86_115.py; never executed.
Covers both private-patch anchors in z_forks/hyper-fork/src/client/connect/http.rs:
  1. 0x2e7c100..0x2e7d609  ConnectingTcp::new (http.rs:494:21)
     Iterates config.url_to_socket_addr: Option<BTreeMap<String, SocketAddr>>, checks dst_url.contains(key),
     panics with "two matching urls {} {} {}" (0x44be0e / Location 0x645a110) on >=2 matches,
     otherwise passes Option<SocketAddr> override into ConnectingTcpRemote::new (0x2e7d9e0).
  2. 0x15aeae0..0x15af9cc  ConnectingTcpRemote::connect state 0 (http.rs:558:85)
     When override_addr is Some(addr), prints "hyper-fork only trying {} on {}\n" (0x44e4d0),
     allocates a 1-element Vec<SocketAddr> (32 B) replacing DNS results, and enters connect (0x15aed6f).
     When override_addr is None, collects DNS SocketAddr list and enters connect (0x15aed6f) or empty-error (0x15af363).
"""

from __future__ import annotations

import hashlib
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
TARGET_REL = 'artifacts/node/115/hl-node'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

sys.path.insert(0, str(ROOT / 'tools'))
import x86_115  # noqa: E402
from x86_115 import (  # noqa: E402
    HEAP_BASE, RAX, RCX, RDI, RDX, R8, R9, RSI, Halt, Machine, load_image,
)

# Authenticated #115 VAs
FDE_CONNECTING_TCP_NEW = 0x2E7C100
CALLEE_REMOTE_NEW = 0x2E7D9E0
FDE_CONNECT_POLL = 0x15AEAE0
CONNECT_STEP_VA = 0x15AED6F
CONNECT_EMPTY_VA = 0x15AF363

FMT_TWO_MATCHING = 0x44BE0E
LOC_TWO_MATCHING = 0x645A110
FMT_ONLY_TRYING = 0x44E4D0

GOT_MALLOC = 0x64DF480
GOT_ALLOC_ERROR = 0x64DF490
GOT_FREE = 0x64DF4A0
GOT_MEMCPY = 0x64DF508
GOT_MEMMOVE = 0x64DF568
GOT_PANIC_FMT = 0x64DF6B8
GOT_BCMP = 0x64DF9F8
GOT_MEMCHR = 0x64DFB70
GOT_PRINT = 0x64E0AE8
GOT_VEC_GROW_ONE = 0x64E1498
GOT_SOCKETADDR_FMT = 0x64E14A0


class Trapped(Exception):
    def __init__(self, tag: str, data: dict):
        super().__init__(tag)
        self.tag = tag
        self.data = data


def encode_sockaddr(spec: str | None) -> bytes:
    """Encode Rust std::net::SocketAddr (32 B): tag u16 (0=V4, 1=V6, 2=None niche)."""
    buf = bytearray(32)
    if spec is None:
        struct.pack_into('<H', buf, 0, 2)
        return bytes(buf)
    if spec.startswith('v4:'):
        ip_s, port_s = spec[3:].rsplit(':', 1)
        octets = bytes(int(x) for x in ip_s.split('.'))
        port = int(port_s)
        struct.pack_into('<H', buf, 0, 0)
        buf[4:8] = octets
        struct.pack_into('<H', buf, 8, port)
        struct.pack_into('<Q', buf, 16, 0x1122334455667788 ^ port)
        return bytes(buf)
    if spec.startswith('v6:'):
        tag_hex, port_s = spec[3:].rsplit(':', 1)
        ip16 = bytes.fromhex(tag_hex.replace(':', ''))
        assert len(ip16) == 16
        port = int(port_s)
        struct.pack_into('<H', buf, 0, 1)
        buf[4:20] = ip16
        struct.pack_into('<H', buf, 20, port)
        struct.pack_into('<I', buf, 24, 0xCAFEBABE)
        struct.pack_into('<I', buf, 28, 0x00000007)
        return bytes(buf)
    raise ValueError(f'bad sockaddr spec {spec}')


def decode_sockaddr(raw: bytes) -> str:
    assert len(raw) == 32
    tag = struct.unpack_from('<H', raw, 0)[0]
    if tag == 2:
        return 'None'
    if tag == 0:
        ip = '.'.join(str(b) for b in raw[4:8])
        port = struct.unpack_from('<H', raw, 8)[0]
        return f'v4:{ip}:{port}'
    if tag == 1:
        ip_hex = raw[4:20].hex()
        port = struct.unpack_from('<H', raw, 20)[0]
        return f'v6:{ip_hex}:{port}'
    return f'raw_tag_{tag}'


def _setup_machine(img, rel, patches: dict[int, bytes] | None = None):
    m = Machine(img, patches=patches)
    m.real = set(m.real) | {0x2E7C000}
    mem = m.memory
    for k, v in rel.items():
        mem.statics[k] = v
    bump = [HEAP_BASE + 0x20000]

    def alloc_sz(sz: int) -> int:
        sz = max(16, (sz + 15) & ~15)
        p = bump[0]
        bump[0] += sz
        mem.put_bytes(p, bytes(sz))
        return p

    def bind_slot(va: int, fn):
        mem.statics[va] = va
        m.slots[va] = fn
        t = rel.get(va, 0)
        if t:
            m.slots[t] = fn
            m.calls[t] = fn

    return m, mem, alloc_sz, bind_slot


def run_connecting_tcp_new(
    img,
    rel,
    dst_host: str,
    overrides: list[tuple[str, str]] | None,
    patches: dict[int, bytes] | None = None,
) -> dict:
    """Execute real #115 0x2e7c100 (ConnectingTcp::new) via tools/x86_115.py."""
    m, mem, alloc_sz, bind_slot = _setup_machine(img, rel, patches=patches)

    sret_va = alloc_sz(0x200)
    dst_bytes = dst_host.encode('utf-8')
    dst_buf = alloc_sz(max(1, len(dst_bytes)))
    if dst_bytes:
        mem.put_bytes(dst_buf, dst_bytes)
    dst_string_va = alloc_sz(24)
    mem.write(dst_string_va + 0x00, 8, len(dst_bytes))
    mem.write(dst_string_va + 0x08, 8, dst_buf)
    mem.write(dst_string_va + 0x10, 8, len(dst_bytes))

    addrs_va = alloc_sz(64)
    cfg_va = alloc_sz(0x80)

    # happy_eyeballs_timeout = None (nanos = 0x3b9aca00 at 0x58)
    mem.write(cfg_va + 0x58, 4, 0x3B9ACA00)
    mem.write(cfg_va + 0x40, 8, 0)
    mem.write(cfg_va + 0x48, 4, 0x3B9ACA00)

    if overrides is None:
        mem.write(cfg_va + 0x20, 4, 0)
    else:
        assert len(overrides) <= 11
        mem.write(cfg_va + 0x20, 4, 1)
        if len(overrides) == 0:
            mem.write(cfg_va + 0x28, 8, 0)
            mem.write(cfg_va + 0x30, 8, 0)
            mem.write(cfg_va + 0x38, 8, 0)
        else:
            leaf_va = alloc_sz(0x280)
            for i, (k, v_spec) in enumerate(overrides):
                mem.put_bytes(leaf_va + i * 32, encode_sockaddr(v_spec))
                kb = k.encode('utf-8')
                kbuf = alloc_sz(max(1, len(kb)))
                if kb:
                    mem.put_bytes(kbuf, kb)
                kbase = leaf_va + 0x168 + i * 24
                mem.write(kbase + 0x00, 8, len(kb))
                mem.write(kbase + 0x08, 8, kbuf)
                mem.write(kbase + 0x10, 8, len(kb))
            mem.write(leaf_va + 0x160, 8, 0)
            mem.write(leaf_va + 0x270, 2, 0)
            mem.write(leaf_va + 0x272, 2, len(overrides))
            mem.write(cfg_va + 0x28, 8, leaf_va)
            mem.write(cfg_va + 0x30, 8, 0)
            mem.write(cfg_va + 0x38, 8, len(overrides))

    def h_bcmp(mm):
        a = mem.bytes_at(mm.regs[RDI], mm.regs[RDX])
        b = mem.bytes_at(mm.regs[RSI], mm.regs[RDX])
        mm.regs[RAX] = 0 if a == b else 1

    def h_memchr(mm):
        p, ch, n = mm.regs[RDI], mm.regs[RSI] & 0xFF, mm.regs[RDX]
        buf = mem.bytes_at(p, n)
        idx = buf.find(bytes([ch]))
        mm.regs[RAX] = (p + idx) if idx != -1 else 0

    def h_panic_fmt(mm):
        raise Trapped('panic', {'fmt_va': mm.regs[RDI], 'loc_va': mm.regs[RDX]})

    def h_remote_new(mm):
        raw32 = mem.bytes_at(mm.regs[R9], 32)
        raise Trapped('ok', {'override_raw': raw32, 'override': decode_sockaddr(raw32)})

    bind_slot(GOT_BCMP, h_bcmp)
    bind_slot(GOT_MEMCHR, h_memchr)
    bind_slot(GOT_PANIC_FMT, h_panic_fmt)
    m.calls[CALLEE_REMOTE_NEW] = h_remote_new

    try:
        m.run(FDE_CONNECTING_TCP_NEW, {RDI: sret_va, RSI: dst_string_va, RDX: addrs_va, RCX: cfg_va})
        return {'status': 'returned'}
    except Trapped as tr:
        return {'status': tr.tag, **tr.data}
    except Halt as exc:
        return {'status': f'halt:{exc}'}


def run_connect_poll_state0(
    img,
    rel,
    override_spec: str | None,
    dns_specs: list[str | None],
    fail_malloc: bool = False,
    patches: dict[int, bytes] | None = None,
) -> dict:
    """Execute real #115 0x15aeae0 state 0 (ConnectingTcpRemote::connect override replacement)."""
    m, mem, alloc_sz, bind_slot = _setup_machine(img, rel, patches=patches)

    sret_va = alloc_sz(0x80)
    fut_va = alloc_sz(0x340)
    remote_va = alloc_sz(0x100)

    mem.write(fut_va + 0x319, 1, 0)
    mem.write(fut_va + 0x308, 8, remote_va)
    mem.write(fut_va + 0x310, 8, 0)
    mem.put_bytes(remote_va + 0x28, encode_sockaddr(override_spec))

    if dns_specs:
        dns_buf = alloc_sz(32 * len(dns_specs))
        for i, sp in enumerate(dns_specs):
            mem.put_bytes(dns_buf + i * 32, encode_sockaddr(sp))
        mem.write(remote_va + 0x50, 8, dns_buf)
        mem.write(remote_va + 0x60, 8, dns_buf + 32 * len(dns_specs))
    else:
        mem.write(remote_va + 0x50, 8, 0x1000)
        mem.write(remote_va + 0x60, 8, 0x1000)

    state = {'printed': False, 'print_fmt_va': 0, 'malloc_sz': 0}

    def h_print(mm):
        state['printed'] = True
        state['print_fmt_va'] = mm.regs[RDI]

    def h_malloc(mm):
        sz = mm.regs[RDI]
        state['malloc_sz'] = sz
        mm.regs[RAX] = 0 if fail_malloc else alloc_sz(sz)

    def h_alloc_error(mm):
        raise Trapped('oom', {'oom_align': mm.regs[RDI], 'oom_size': mm.regs[RSI], **state})

    def h_vec_grow_one(mm):
        rv = mm.regs[RDI]
        old_cap = mem.read(rv, 8)
        old_ptr = mem.read(rv + 8, 8)
        new_cap = 4 if old_cap == 0 else old_cap * 2
        new_ptr = alloc_sz(new_cap * 32)
        if old_cap > 0:
            mem.put_bytes(new_ptr, mem.bytes_at(old_ptr, old_cap * 32))
        mem.write(rv, 8, new_cap)
        mem.write(rv + 8, 8, new_ptr)

    bind_slot(GOT_PRINT, h_print)
    bind_slot(GOT_MALLOC, h_malloc)
    bind_slot(GOT_ALLOC_ERROR, h_alloc_error)
    bind_slot(GOT_VEC_GROW_ONE, h_vec_grow_one)
    mem.statics[GOT_SOCKETADDR_FMT] = GOT_SOCKETADDR_FMT

    # Intercept transition to connect (0x15aed6f) or empty-error (0x15af363) via patch-free stop_at
    def capture(label: str):
        ptr = mem.read(fut_va + 0x20, 8)
        cap = mem.read(fut_va + 0x30, 8)
        end = mem.read(fut_va + 0x38, 8)
        count = (end - ptr) // 32 if end >= ptr else 0
        items = [decode_sockaddr(mem.bytes_at(ptr + i * 32, 32)) for i in range(count)]
        raise Trapped(label, {'cap': cap, 'items': items, **state})

    orig_step = m.step
    def traced_step(row):
        if row.va == CONNECT_STEP_VA:
            capture('connect')
        elif row.va == CONNECT_EMPTY_VA:
            capture('empty')
        return orig_step(row)

    m.step = traced_step  # type: ignore[method-assign]
    try:
        m.run(FDE_CONNECT_POLL, {RDI: sret_va, RSI: fut_va, RDX: 0})
        return {'status': 'returned', **state}
    except Trapped as tr:
        return {'status': tr.tag, **tr.data}
    except Halt as exc:
        return {'status': f'halt:{exc}', **state}


def model_connecting_tcp_new(dst_host: str, overrides: list[tuple[str, str]] | None) -> str:
    if overrides is None:
        return 'ok:None'
    matched: str | None = None
    for pattern, addr in overrides:
        if pattern in dst_host:
            if matched is not None:
                return f'panic:{hex(FMT_TWO_MATCHING)}:{hex(LOC_TWO_MATCHING)}'
            matched = addr
    return f'ok:{matched if matched is not None else "None"}'


def model_connect_poll_state0(
    override_spec: str | None,
    dns_specs: list[str | None],
    fail_malloc: bool = False,
) -> str:
    if override_spec is not None:
        if fail_malloc:
            return f'oom:4:32:printed={hex(FMT_ONLY_TRYING)}'
        return f'connect:printed={hex(FMT_ONLY_TRYING)}:malloc=32:cap=1:items=[{override_spec}]'
    kept = []
    for sp in dns_specs:
        if sp is None:
            break
        kept.append(sp)
    if not kept:
        return 'empty:printed=none:cap=0:items=[]'
    return f'connect:printed=none:items=[{",".join(kept)}]'


CONNECTING_TCP_VECTORS: list[tuple[str, str, list[tuple[str, str]] | None]] = [
    ('none_map', 'https://api.hyperliquid.xyz/info', None),
    ('empty_map', 'https://api.hyperliquid.xyz/info', []),
    ('no_match_1', 'https://other.example.org/info', [('api.hyperliquid.xyz', 'v4:10.0.0.1:443')]),
    ('no_match_2', 'https://short', [('longer-pattern.example.com', 'v4:10.0.0.1:443')]),
    ('exact_match_v4', 'api.hyperliquid.xyz', [('api.hyperliquid.xyz', 'v4:10.0.0.1:443')]),
    ('exact_miss_same_len', 'api.hyperliquid.xyx', [('api.hyperliquid.xyz', 'v4:10.0.0.1:443')]),
    ('substr_mid_v4', 'https://api.hyperliquid.xyz/exchange', [('hyperliquid.xyz', 'v4:10.1.2.3:8443')]),
    ('substr_prefix_v4', 'rpc.testnet.local:3001/evm', [('rpc.testnet', 'v4:127.0.0.1:3001')]),
    ('substr_suffix_v6', 'https://node.internal.mesh', [('internal.mesh', 'v6:20010db8000000000000000000000001:443')]),
    ('single_char_short_hit', 'abc.def', [('d', 'v4:192.168.1.10:80')]),
    ('single_char_short_miss', 'abc.efg', [('z', 'v4:192.168.1.10:80')]),
    ('single_char_long_hit', 'https://very-long-hostname-over-16-bytes.example.com', [('z', 'v4:10.0.0.9:80'), ('x', 'v4:10.0.0.8:80')]),
    ('empty_pattern_matches', 'anything.local', [('', 'v4:127.0.0.2:9000')]),
    ('multi_entries_first', 'https://alpha.node/info', [('alpha', 'v4:10.0.1.1:443'), ('beta', 'v4:10.0.2.2:443'), ('gamma', 'v4:10.0.3.3:443')]),
    ('multi_entries_middle', 'https://beta.node/info', [('alpha', 'v4:10.0.1.1:443'), ('beta', 'v4:10.0.2.2:443'), ('gamma', 'v4:10.0.3.3:443')]),
    ('multi_entries_last', 'https://gamma.node/info', [('alpha', 'v4:10.0.1.1:443'), ('beta', 'v4:10.0.2.2:443'), ('gamma', 'v4:10.0.3.3:443')]),
    ('multi_entries_miss', 'https://delta.node/info', [('alpha', 'v4:10.0.1.1:443'), ('beta', 'v4:10.0.2.2:443'), ('gamma', 'v4:10.0.3.3:443')]),
    ('five_entries_v6_hit', 'https://s5.cluster.internal', [
        ('s1.cluster', 'v4:10.0.0.1:443'),
        ('s2.cluster', 'v4:10.0.0.2:443'),
        ('s3.cluster', 'v4:10.0.0.3:443'),
        ('s4.cluster', 'v4:10.0.0.4:443'),
        ('s5.cluster', 'v6:00000000000000000000000000000001:8443'),
    ]),
    ('utf8_substr_hit', 'https://n\u00f6de.hyperliquid.xyz/api', [('n\u00f6de', 'v4:10.9.9.9:443')]),
    ('utf8_substr_miss', 'https://node.hyperliquid.xyz/api', [('n\u00f6de', 'v4:10.9.9.9:443')]),
    ('dup_panic_two_substr', 'https://api.hyperliquid.xyz/info', [('api.', 'v4:10.0.0.1:443'), ('hyperliquid.xyz', 'v4:10.0.0.2:443')]),
    ('dup_panic_prefix_and_full', 'api.hyperliquid.xyz', [('api', 'v4:10.0.0.1:443'), ('api.hyperliquid.xyz', 'v4:10.0.0.2:443')]),
    ('dup_panic_empty_and_nonempty', 'https://api.test', [('', 'v4:10.0.0.1:443'), ('api', 'v4:10.0.0.2:443')]),
    ('dup_panic_among_four', 'https://eu.api.hl.xyz', [
        ('asia.', 'v4:10.0.0.1:443'),
        ('eu.', 'v4:10.0.0.2:443'),
        ('us.', 'v4:10.0.0.3:443'),
        ('hl.xyz', 'v4:10.0.0.4:443'),
    ]),
]

CONNECT_POLL_VECTORS: list[tuple[str, str | None, list[str | None], bool]] = [
    ('override_v4_ignores_empty_dns', 'v4:10.1.2.3:443', [], False),
    ('override_v4_replaces_multi_dns', 'v4:10.1.2.3:443', ['v4:1.1.1.1:443', 'v4:8.8.8.8:443'], False),
    ('override_v6_replaces_v4_dns', 'v6:20010db8000000000000000000000001:8443', ['v4:1.1.1.1:443'], False),
    ('override_v4_oom_triggers_alloc_error', 'v4:10.1.2.3:443', [], True),
    ('no_override_empty_dns', None, [], False),
    ('no_override_sentinel_only', None, [None], False),
    ('no_override_one_v4', None, ['v4:192.0.2.1:443'], False),
    ('no_override_two_v4', None, ['v4:192.0.2.1:443', 'v4:192.0.2.2:8443'], False),
    ('no_override_three_mixed', None, ['v4:192.0.2.1:443', 'v6:00000000000000000000000000000001:3001', 'v4:192.0.2.3:80'], False),
    ('no_override_stops_at_sentinel', None, ['v4:192.0.2.1:443', None, 'v4:192.0.2.9:443'], False),
    ('no_override_five_grows_vec', None, [
        'v4:192.0.2.1:443', 'v4:192.0.2.2:443', 'v4:192.0.2.3:443',
        'v4:192.0.2.4:443', 'v4:192.0.2.5:443',
    ], False),
    ('override_v6_loopback', 'v6:00000000000000000000000000000001:3001', ['v4:127.0.0.1:80'], False),
]


def format_tcp_new_res(res: dict) -> str:
    if res['status'] == 'ok':
        return f"ok:{res['override']}"
    if res['status'] == 'panic':
        return f"panic:{hex(res['fmt_va'])}:{hex(res['loc_va'])}"
    return f"err:{res['status']}"


def format_poll_res(res: dict) -> str:
    p = hex(res['print_fmt_va']) if res.get('printed') else 'none'
    if res['status'] == 'oom':
        return f"oom:{res['oom_align']}:{res['oom_size']}:printed={p}"
    if res['status'] == 'empty':
        return f"empty:printed={p}:cap={res['cap']}:items=[]"
    if res['status'] == 'connect':
        items_s = ','.join(res['items'])
        if res.get('printed'):
            return f"connect:printed={p}:malloc={res.get('malloc_sz', 0)}:cap={res['cap']}:items=[{items_s}]"
        return f"connect:printed={p}:items=[{items_s}]"
    return f"err:{res['status']}"


def run_all(img, rel, patches: dict[int, bytes] | None = None) -> list[tuple[str, str, str, str]]:
    rows = []
    for name, host, ov in CONNECTING_TCP_VECTORS:
        got = format_tcp_new_res(run_connecting_tcp_new(img, rel, host, ov, patches=patches))
        want = model_connecting_tcp_new(host, ov)
        rows.append(('connecting_tcp_new_2e7c100', name, want, got))
    for name, ov, dns, oom in CONNECT_POLL_VECTORS:
        got = format_poll_res(run_connect_poll_state0(img, rel, ov, dns, fail_malloc=oom, patches=patches))
        want = model_connect_poll_state0(ov, dns, fail_malloc=oom)
        rows.append(('connect_poll_state0_15aeae0', name, want, got))
    return rows


MUTATION_CONTROLS = [
    ('flip_some_tag_check_2e7c144', 0x2E7C144, b'\x02'),         # cmpl $1 -> $2
    ('flip_dup_panic_branch_2e7ceb7', 0x2E7CEB7, b'\x84'),       # jne -> je
    ('flip_sockaddr_stride_2e7cebf', 0x2E7CEBF, b'\x04'),        # shl $5 -> $4
    ('flip_empty_pattern_branch_2e7c3e8', 0x2E7C3E8, b'\x85'),   # je -> jne
    ('flip_override_niche_15aeb3d', 0x15AEB3D, b'\x00'),         # cmpw $2 -> $0
    ('flip_override_branch_15aeb3f', 0x15AEB3F, b'\x84'),        # jne -> je
    ('flip_malloc_size_15aeca5', 0x15AECA5, b'\x10'),            # mov $0x20 -> $0x10
    ('flip_oom_size_15aed1b', 0x15AED1B, b'\x10'),               # mov $0x20 -> $0x10 (handle_alloc_error)
    ('flip_len_one_15aeccc', 0x15AECCC, b'\x02'),                # mov $1 -> $2
]


def main(argv: list[str]) -> int:
    write_mode = '--write' in argv
    got_sha = hashlib.sha256((ROOT / TARGET_REL).read_bytes()).hexdigest()
    if got_sha != TARGET_SHA256:
        raise RuntimeError(f'Target #115 SHA-256 mismatch: {got_sha}')

    img = load_image()
    rel = img.relative()
    # Verify exact #115 .rodata format templates & panic Location
    fmt1 = img.blob[img.offset(FMT_TWO_MATCHING):img.offset(FMT_TWO_MATCHING) + 25]
    assert b'two matching urls ' in fmt1, f'unexpected fmt1: {fmt1!r}'
    fmt2 = img.blob[img.offset(FMT_ONLY_TRYING):img.offset(FMT_ONLY_TRYING) + 32]
    assert b'hyper-fork only trying ' in fmt2, f'unexpected fmt2: {fmt2!r}'
    loc_ptr = rel[LOC_TWO_MATCHING]
    loc_len, loc_line, loc_col = struct.unpack_from('<QII', img.blob, img.offset(LOC_TWO_MATCHING + 8))
    loc_file = img.blob[img.offset(loc_ptr):img.offset(loc_ptr) + loc_len].decode('utf-8')
    assert loc_file == 'z_forks/hyper-fork/src/client/connect/http.rs' and (loc_line, loc_col) == (494, 21), (
        f'unexpected Location: {loc_file}:{loc_line}:{loc_col}'
    )

    rows = run_all(img, rel)
    for fn, name, want, got in rows:
        if got != want:
            raise AssertionError(f'{fn}:{name}: got {got!r} != want {want!r}')

    tsv_lines = ['entrypoint\tvector\texpected\tobserved']
    for fn, name, want, got in rows:
        tsv_lines.append(f'{fn}\t{name}\t{want}\t{got}')
    tsv_text = '\n'.join(tsv_lines) + '\n'

    if write_mode:
        (HERE / 'vectors.tsv').write_text(tsv_text, encoding='utf-8')
    else:
        committed = (HERE / 'vectors.tsv').read_text(encoding='utf-8')
        if committed != tsv_text:
            raise AssertionError('Committed vectors.tsv diverges from live #115 emulation')

    baseline = {(fn, name): got for fn, name, _, got in rows}
    for cname, va, repl in MUTATION_CONTROLS:
        mrows = run_all(img, rel, patches={va + i: b for i, b in enumerate(repl)})
        changed = [f'{fn}:{name}' for fn, name, _, got in mrows if baseline[(fn, name)] != got]
        if not changed:
            raise AssertionError(f'Mutation control {cname} at {hex(va)} did not alter any vector')
        print(f'CONTROL PASS {cname} ({hex(va)}): altered {len(changed)} vector(s), e.g. {changed[0]}')

    print(
        f'OK: {len(rows)} emulated #115 hyper-fork patch vectors match '
        f'(24 on 0x2e7c100 ConnectingTcp::new + 12 on 0x15aeae0 ConnectingTcpRemote::connect); '
        f'{len(MUTATION_CONTROLS)}/{len(MUTATION_CONTROLS)} binary-mutation controls rejected'
    )
    return 0


if __name__ == '__main__':
    raise SystemExit(main(sys.argv[1:]))
