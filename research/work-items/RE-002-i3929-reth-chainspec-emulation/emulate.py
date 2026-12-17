#!/usr/bin/env python3
"""Live #115 x86_115.py differential emulation of z_forks/reth-chainspec ChainSpecBuilder::build (0x5bccf90).

Static only — authenticated artifacts/node/115/hl-node is interpreted by tools/x86_115.py; never executed.
Covers z_forks/reth-chainspec/src/spec.rs:1220:36 & 1222:31 (0x5bccf90..0x5bcd9e5, 2,645 B):
  1. BTreeMap<&'static str, ForkCondition> lookup of "Paris" (0x45a5af, len 5) inside hardforks (0x398);
  2. Extraction of paris_block_and_final_difficulty when Paris is TTD (tags 0/1) vs None for Block/Timestamp/Never/absent;
  3. Option<Genesis> niche check against .rodata 0x452990 -> panic "The genesis is required" (0x940a8c / 0x64be3f8);
  4. Option<Chain> niche check (tag == 2) -> panic "The chain is required" (0x940aa3 / 0x64be410);
  5. Handoff to make_genesis_header (0x64ec230 -> 0x5bcd9f0) with exact copied Genesis, Chain, and Paris TTD state.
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
from x86_115 import (  # noqa: E402
    HEAP_BASE, RAX, RDI, RDX, RSI, RSP, R13, Halt, Machine, load_image,
)

FDE_CHAINSPEC_BUILD = 0x5BCCF90
GOT_MEMCPY = 0x64DF508
GOT_MEMCMP = 0x64DFB50
GOT_EXPECT_FAILED = 0x64DF770
GOT_MAKE_GENESIS_HEADER = 0x64EC230

STR_GENESIS_REQ = 0x940A8C
LOC_GENESIS_REQ = 0x64BE3F8
STR_CHAIN_REQ = 0x940AA3
LOC_CHAIN_REQ = 0x64BE410
NICHE_GENESIS_NONE = 0x452990
STR_PARIS = 0x45A5AF


class Trapped(Exception):
    def __init__(self, tag: str, data: dict):
        super().__init__(tag)
        self.tag = tag
        self.data = data


def encode_fork_condition(spec: tuple) -> bytes:
    """Encode 56-byte ForkCondition matching #115 reth-ethereum-forks ABI."""
    buf = bytearray(56)
    kind = spec[0]
    if kind == 'ttd_none':
        _, act_blk, u256_limbs = spec
        struct.pack_into('<Q', buf, 0x00, 0)
        struct.pack_into('<Q', buf, 0x08, 0)
        struct.pack_into('<Q', buf, 0x10, act_blk)
        struct.pack_into('<4Q', buf, 0x18, *u256_limbs)
    elif kind == 'ttd_some':
        _, act_blk, fork_blk, u256_limbs = spec
        struct.pack_into('<Q', buf, 0x00, 1)
        struct.pack_into('<Q', buf, 0x08, fork_blk)
        struct.pack_into('<Q', buf, 0x10, act_blk)
        struct.pack_into('<4Q', buf, 0x18, *u256_limbs)
    elif kind == 'block':
        struct.pack_into('<QQ', buf, 0x00, 2, spec[1])
    elif kind == 'timestamp':
        struct.pack_into('<QQ', buf, 0x00, 4, spec[1])
    elif kind == 'never':
        struct.pack_into('<Q', buf, 0x00, 5)
    elif kind == 'tag6':
        struct.pack_into('<Q', buf, 0x00, 6)
    else:
        raise ValueError(f'unknown ForkCondition {spec}')
    return bytes(buf)


def run_chainspec_build(
    img,
    rel,
    hardforks: list[tuple[str, tuple]],
    has_genesis: bool,
    chain: tuple[int, int] | None,
    patches: dict[int, int] | None = None,
) -> dict:
    m = Machine(img, patches=patches)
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

    sret_va = alloc_sz(0x800)
    builder_va = alloc_sz(0x400)

    # 1. Option<Genesis> at builder + 0x000..0x370 (880 B)
    if not has_genesis:
        mem.put_bytes(builder_va, img.blob[img.offset(NICHE_GENESIS_NONE):img.offset(NICHE_GENESIS_NONE) + 16])
    else:
        mem.write(builder_va + 0x00, 8, 1)
        mem.write(builder_va + 0x08, 8, 0xAABBCCDD11223344)
        mem.write(builder_va + 0x10, 8, 0x5566778899AABBCC)

    # 2. Option<Chain> at builder + 0x370..0x380 (16 B; tag==2 is None)
    if chain is None:
        mem.write(builder_va + 0x370, 4, 2)
    else:
        tag, cid = chain
        mem.write(builder_va + 0x370, 8, tag)
        mem.write(builder_va + 0x378, 8, cid)

    # 3. hardforks.map: BTreeMap<&'static str, ForkCondition> at builder + 0x398..0x3b0
    if not hardforks:
        mem.write(builder_va + 0x398, 8, 0)
        mem.write(builder_va + 0x3A0, 8, 0)
        mem.write(builder_va + 0x3A8, 8, 0)
    else:
        items = sorted(hardforks, key=lambda kv: kv[0])
        assert len(items) <= 11
        leaf_va = alloc_sz(0x340)
        # Keys: 11 * 16B (&str ptr, len) at 0x00..0xb0
        # Values: 11 * 56B (ForkCondition) at 0xb8..0x320 (note 0x5bccff0: lea 0x98(%rcx),%r15; loop adds 0x38 then reads -0x18(%r15) = 0xb8 + i*0x38!)
        for i, (name, cond_spec) in enumerate(items):
            nb = name.encode('utf-8')
            nbuf = alloc_sz(max(1, len(nb)))
            if nb:
                mem.put_bytes(nbuf, nb)
            mem.write(leaf_va + i * 16 + 0, 8, nbuf)
            mem.write(leaf_va + i * 16 + 8, 8, len(nb))
            mem.put_bytes(leaf_va + 0xB8 + i * 56, encode_fork_condition(cond_spec))
        mem.write(leaf_va + 0x322, 2, len(items))
        mem.write(builder_va + 0x398, 8, leaf_va)
        mem.write(builder_va + 0x3A0, 8, 0)
        mem.write(builder_va + 0x3A8, 8, len(items))

    def h_memcpy(mm):
        if mm.regs[RDX]:
            mem.put_bytes(mm.regs[RDI], mem.bytes_at(mm.regs[RSI], mm.regs[RDX]))
        mm.regs[RAX] = mm.regs[RDI]

    def h_memcmp(mm):
        a = mem.bytes_at(mm.regs[RDI], mm.regs[RDX])
        b = mem.bytes_at(mm.regs[RSI], mm.regs[RDX])
        mm.regs[RAX] = (0 if a == b else (-1 if a < b else 1)) & 0xFFFFFFFFFFFFFFFF

    def h_expect_failed(mm):
        raise Trapped('panic', {
            'msg_va': mm.regs[RDI],
            'msg_len': mm.regs[RSI],
            'loc_va': mm.regs[RDX],
        })

    def h_make_genesis_header(mm):
        rsp = mm.regs[RSP]
        has_paris = mem.read(rsp, 8)
        chain_tag = mem.read(rsp + 0x20, 8)
        chain_id = mem.read(rsp + 0x28, 8)
        gen_w0 = mem.read(mm.regs[RSI], 8)
        gen_w1 = mem.read(mm.regs[RSI] + 8, 8)
        gen_w2 = mem.read(mm.regs[RSI] + 16, 8)
        if has_paris == 1:
            # In 0x5bcd0c3..0x5bcd0d5: r13 = activation_block, rsp+0x40..0x60 = U256 (0x5bcd0cd movaps xmm0, 0x40(%rsp) / xmm1, 0x50(%rsp))
            # Note: xmm0/xmm1 stored at rsp+0x40..0x60; verify exact bytes!
            u256 = struct.unpack('<4Q', mem.bytes_at(rsp + 0x40, 32))
            paris_info = (1, mm.regs[R13], u256)
        else:
            paris_info = (0, 0, (0, 0, 0, 0))
        raise Trapped('ok', {
            'paris': paris_info,
            'chain': (chain_tag, chain_id),
            'gen_head': (gen_w0, gen_w1, gen_w2),
        })

    bind_slot(GOT_MEMCPY, h_memcpy)
    bind_slot(GOT_MEMCMP, h_memcmp)
    bind_slot(GOT_EXPECT_FAILED, h_expect_failed)
    bind_slot(GOT_MAKE_GENESIS_HEADER, h_make_genesis_header)

    try:
        m.run(FDE_CHAINSPEC_BUILD, {RDI: sret_va, RSI: builder_va})
        return {'status': 'returned'}
    except Trapped as tr:
        return {'status': tr.tag, **tr.data}
    except Halt as exc:
        return {'status': f'halt:{exc}'}


def model_chainspec_build(
    hardforks: list[tuple[str, tuple]],
    has_genesis: bool,
    chain: tuple[int, int] | None,
) -> str:
    paris_val = None
    for k, cond in hardforks:
        if k == 'Paris':
            if cond[0] == 'ttd_none':
                paris_val = (1, cond[1], cond[2])
            elif cond[0] == 'ttd_some':
                paris_val = (1, cond[1], cond[3])
            else:
                paris_val = (0, 0, (0, 0, 0, 0))
            break
    if paris_val is None:
        paris_val = (0, 0, (0, 0, 0, 0))
    if not has_genesis:
        return f'panic:{hex(STR_GENESIS_REQ)}:23:{hex(LOC_GENESIS_REQ)}'
    if chain is None:
        return f'panic:{hex(STR_CHAIN_REQ)}:21:{hex(LOC_CHAIN_REQ)}'
    return f'ok:paris={paris_val[0]}:{paris_val[1]}:{list(paris_val[2])}:chain={chain[0]}:{chain[1]}'


def fmt_res(res: dict) -> str:
    if res['status'] == 'panic':
        return f"panic:{hex(res['msg_va'])}:{res['msg_len']}:{hex(res['loc_va'])}"
    if res['status'] == 'ok':
        p = res['paris']
        c = res['chain']
        return f'ok:paris={p[0]}:{p[1]}:{list(p[2])}:chain={c[0]}:{c[1]}'
    return f"err:{res['status']}"


VECTORS = [
    ('missing_genesis_empty_forks', [], False, (0, 1)),
    ('missing_genesis_with_paris_ttd', [('Paris', ('ttd_none', 15537394, (1, 2, 3, 4)))], False, (0, 1)),
    ('missing_chain_empty_forks', [], True, None),
    ('missing_chain_with_paris_ttd', [('Paris', ('ttd_some', 15537394, 15537393, (9, 0, 0, 0)))], True, None),
    ('ok_empty_forks_mainnet', [], True, (0, 1)),
    ('ok_no_paris_only_other_forks', [('Berlin', ('block', 12244000)), ('London', ('block', 12965000)), ('Shanghai', ('timestamp', 1681338455))], True, (1, 999)),
    ('ok_paris_prefix_miss', [('Pari', ('ttd_none', 100, (1, 0, 0, 0))), ('ParisX', ('ttd_none', 200, (2, 0, 0, 0)))], True, (1, 998)),
    ('ok_paris_block_not_ttd', [('Paris', ('block', 15537394))], True, (0, 1)),
    ('ok_paris_timestamp_not_ttd', [('Paris', ('timestamp', 1663224179))], True, (0, 1)),
    ('ok_paris_never_not_ttd', [('Paris', ('never',))], True, (0, 1)),
    ('ok_paris_tag6_not_ttd', [('Paris', ('tag6',))], True, (0, 1)),
    ('ok_paris_ttd_none_zero', [('Paris', ('ttd_none', 0, (0, 0, 0, 0)))], True, (0, 1)),
    ('ok_paris_ttd_none_mainnet', [('Paris', ('ttd_none', 15537394, (0x123456789ABCDEF0, 0x0FEDCBA987654321, 0x1111, 0x2222)))], True, (0, 1)),
    ('ok_paris_ttd_some_with_fork_blk', [('Paris', ('ttd_some', 15537394, 15537393, (58750003716598352816469 & ((1<<64)-1), 58750003716598352816469 >> 64, 0, 0)))], True, (1, 999)),
    ('ok_paris_ttd_among_7_forks', [
        ('Berlin', ('block', 12244000)),
        ('Cancun', ('timestamp', 1710338135)),
        ('London', ('block', 12965000)),
        ('Osaka', ('timestamp', 1760000000)),
        ('Paris', ('ttd_some', 15537394, 15537393, (77, 88, 99, 111))),
        ('Prague', ('timestamp', 1746612311)),
        ('Shanghai', ('timestamp', 1681338455)),
    ], True, (1, 999)),
    ('ok_paris_first_in_leaf', [('Paris', ('ttd_none', 42, (1, 0, 0, 0))), ('Prague', ('timestamp', 200)), ('Shanghai', ('timestamp', 300))], True, (1, 998)),
    ('ok_paris_last_in_leaf', [('Berlin', ('block', 1)), ('London', ('block', 2)), ('Paris', ('ttd_none', 99, (5, 6, 7, 8)))], True, (1, 999)),
    ('ok_paris_u64_max_act_blk', [('Paris', ('ttd_none', (1 << 64) - 1, ((1 << 64) - 1, 0, 0, 1)))], True, (0, 1)),
]

MUTATION_CONTROLS = [
    ('flip_empty_map_branch_5bccfc3', 0x5BCCFC3, 0x85),   # je -> jne (inverts empty BTreeMap check)
    ('flip_paris_len_5bcd026', 0x5BCD026, 0x06),          # sub $5 -> $6 (breaks "Paris" len=5 match)
    ('flip_ttd_tag_bound_5bcd0b7', 0x5BCD0B7, 0x03),      # cmp $2 -> $3 (treats Block as TTD!)
    ('flip_genesis_niche_branch_5bcd106', 0x5BCD106, 0x85), # je -> jne (inverts Option<Genesis> check)
    ('flip_chain_niche_val_5bcd13f', 0x5BCD13F, 0x01),    # cmpl $2 -> $1 (corrupts Option<Chain> niche)
    ('flip_chain_niche_branch_5bcd141', 0x5BCD141, 0x85), # je -> jne (inverts Option<Chain> check)
]


def run_all(img, rel, patches: dict[int, int] | None = None):
    rows = []
    for name, hf, has_gen, ch in VECTORS:
        got = fmt_res(run_chainspec_build(img, rel, hf, has_gen, ch, patches=patches))
        want = model_chainspec_build(hf, has_gen, ch)
        rows.append((name, want, got))
    return rows


def main(argv: list[str]) -> int:
    write_mode = '--write' in argv
    got_sha = hashlib.sha256((ROOT / TARGET_REL).read_bytes()).hexdigest()
    if got_sha != TARGET_SHA256:
        raise RuntimeError(f'Target #115 SHA-256 mismatch: {got_sha}')

    img = load_image()
    rel = img.relative()

    assert img.blob[img.offset(STR_GENESIS_REQ):img.offset(STR_GENESIS_REQ) + 23] == b'The genesis is required'
    assert img.blob[img.offset(STR_CHAIN_REQ):img.offset(STR_CHAIN_REQ) + 21] == b'The chain is required'
    assert img.blob[img.offset(STR_PARIS):img.offset(STR_PARIS) + 5] == b'Paris'

    rows = run_all(img, rel)
    for name, want, got in rows:
        if got != want:
            raise AssertionError(f'{name}: got {got!r} != want {want!r}')

    tsv = 'vector\texpected\tobserved\n' + '\n'.join(f'{n}\t{w}\t{g}' for n, w, g in rows) + '\n'
    if write_mode:
        (HERE / 'vectors.tsv').write_text(tsv, encoding='utf-8')
    else:
        if (HERE / 'vectors.tsv').read_text(encoding='utf-8') != tsv:
            raise AssertionError('Committed vectors.tsv diverges from live #115 emulation')

    base = {n: g for n, _, g in rows}
    for cname, va, byte_val in MUTATION_CONTROLS:
        mrows = run_all(img, rel, patches={va: byte_val})
        changed = [n for n, _, g in mrows if base[n] != g]
        if not changed:
            raise AssertionError(f'Mutation control {cname} at {hex(va)} altered 0 vectors')
        print(f'CONTROL PASS {cname} ({hex(va)}): altered {len(changed)} vector(s), e.g. {changed[0]}')

    print(
        f'OK: {len(rows)} emulated #115 reth-chainspec ChainSpecBuilder::build (0x5bccf90) vectors match; '
        f'{len(MUTATION_CONTROLS)}/{len(MUTATION_CONTROLS)} binary-mutation controls rejected'
    )
    return 0


if __name__ == '__main__':
    raise SystemExit(main(sys.argv[1:]))
