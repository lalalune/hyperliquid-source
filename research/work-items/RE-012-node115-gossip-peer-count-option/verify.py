#!/usr/bin/env python3
"""RE-012 node #115: what startup stores in GossipConfigInner.n_gossip_peers, and where the 8 is applied.

Re-derives from the pinned ELF:

1. Startup 0x5644fd0 builds its fixed config on two routes. The explicit-root arm 0x56453e4 is reached
   only from the jno at 0x5644ffc. The built-in arm joins the Sandbox and Testnet entries of chain
   table 0x9287b4 at 0x5645b6d. Both routes meet at 0x5645408. tools/x86_115.py runs the target bytes
   from the function entry to 0x5645449 on each route. The stored value is read at the field offsets
   recorded by RE-012-node115-gossip-config-field-types (pinned by digest): n_gossip_peers tag 0, i.e.
   None, with its payload left unwritten; discovery on; no split; an empty reserved set.
2. Admission 0x5a62b6f, run from the tag test to the threshold store. Tag 0 stores 8 at 0x5a62c23
   whatever the payload. Tag 1 clips the payload to 8..=100 and stores it at 0x5a62b97.
3. The reload success branch moves the 0x48 decoded bytes into the tracker (0x57d3140..0x57d317b).
4. A census of every FDE in .text finds one 8..100 clamp, the admission one.

The CFG facts come from the flow engine of RE-012-node115-startup-join-input-sources, pinned by
digest. The target is read as bytes and is never executed: x86_115 interprets the decoded
instructions in Python, and the three calls on the built-in route are served by stubs.

    python3 research/work-items/RE-012-node115-gossip-peer-count-option/verify.py
    python3 research/work-items/RE-012-node115-gossip-peer-count-option/verify.py --write
"""
import bisect
import hashlib
import importlib.util
import json
import re
import sys
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import x86_115 as x  # noqa: E402  shared #115 interpreter (RE-003)

RECORDS = HERE / 'records.json'
ENGINE = ROOT / 'research/work-items/RE-012-node115-startup-join-input-sources/verify.py'
ENGINE_SHA256 = '12fb39c4d0aeec7f4e9de28d6f9cb6e1f3f48ebf9867a8ca949675e118cadf07'
FIELDS = ROOT / 'research/work-items/RE-012-node115-gossip-config-field-types/records.json'
FIELDS_SHA256 = 'aafb659ec0f79b8938da7384e3a136a19ce70b4ebd92d6fa56024281b77f6110'


def pinned(path, digest):
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != digest:
        print(f'FAIL: {path.relative_to(ROOT)} does not match its pinned digest')
        sys.exit(1)
    return raw


def load_engine():
    pinned(ENGINE, ENGINE_SHA256)
    spec = importlib.util.spec_from_file_location('join_input_engine', ENGINE)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


v = load_engine()
need, h, text = v.need, v.h, v.text

STARTUP, STARTUP_END = 0x5644fd0, 0x5645ffb
EXPLICIT, BUILTIN, INIT, STOP = 0x56453e4, 0x5645b6d, 0x5645408, 0x5645449
TABLE_JMP, TABLE = 0x56454a6, 0x9287b4
ADMIT, ADMIT_END = 0x5a628d0, 0x5a630f2
TAG_TEST, CLAMP_STORE, NONE_STORE = 0x5a62b6f, 0x5a62b97, 0x5a62c23
CLIPPED, UNCHANGED, AFTER_NONE = 0x5a62ba1, 0x5a62c16, 0x5a62c2c
RELOAD_MOVE, RELOAD_MOVE_END = 0x57d3140, 0x57d317b
ALLOC_SLOT, IS_FILE_SLOT, FREE_SLOT = 0x64df480, 0x64e0950, 0x64df4a0
VARIANT = 0x120          # frame offset of the startup variant tag; the config follows at +0x128
CONFIG = VARIANT + 8
UNWRITTEN = bytes([x.STACK_MARK])
ROOT_WORDS = 0x200       # heap offset of the explicit root words


class Stopped(Exception):
    pass


class Probe(x.Machine):
    """x86_115 machine that stops before the first instruction listed in `stops`."""
    stops = ()

    def step(self, row):
        if row.va in self.stops:
            raise Stopped(row.va)
        return super().step(row)


def field_offsets():
    rows = json.loads(pinned(FIELDS, FIELDS_SHA256))['formatter']['fields_in_call_order']
    return {r['field']: int(r['offset'], 16) for r in rows}


# ---------------------------------------------------------------- 1. startup routes (static)
ALLOC_FAIL = 0x5645d0e   # shared allocation-failure exit of the two built-in arms


def line(f, lo, last, what, exits=()):
    """Straight line: every instruction in [lo, last) continues only to the next one, except that the
    branches listed in exits may also leave for the allocation-failure exit."""
    out, a = [], lo
    while a != last:
        need(a in f.insns and a in f.state, f'{h(a)} on normal flow ({what})')
        nxt = a + f.insns[a].size
        want = [ALLOC_FAIL, nxt] if a in exits else [nxt]
        need(f.succ[a] == want, f'straight line at {h(a)} ({what}): {[h(s) for s in f.succ[a]]}')
        out.append(text(f.insns[a]))
        a = nxt
    out.append(text(f.insns[last]))
    return out


def routes(elf, ext):
    need(ext.get(STARTUP) == STARTUP_END, 'startup FDE extent')
    f = v.Flow(elf, STARTUP, STARTUP_END, {})
    need(TABLE_JMP in f.tables and f.tables[TABLE_JMP][0] == TABLE, 'chain table at 0x56454a6')
    arms = [h(t) for t in f.tables[TABLE_JMP][1]]
    need(arms == ['0x56454a8', '0x5645b1a', '0x5645b41', '0x56454a8'], f'chain arms {arms}')
    preds = {h(a): [h(p) for p in f.preds(a)] for a in (EXPLICIT, 0x5645b1a, 0x5645b41, BUILTIN, INIT)}
    need(preds == {'0x56453e4': ['0x5644ffc'], '0x5645b1a': ['0x56454a6'], '0x5645b41': ['0x56454a6'],
                   '0x5645b6d': ['0x5645b3f', '0x5645b68'], '0x5645408': ['0x5645405', '0x5645b94']},
         f'route predecessors {preds}')
    need(text(f.insns[0x5644ffc]) == '0x5644ffc jno 0x56453e4', 'explicit arm branch')
    need(f.succ[0x5645b3f] == [BUILTIN] and f.succ[0x5645b94] == [INIT], 'built-in jumps')
    d, r = f.reg_defs(0x5644fe1, 'rsi')
    need(not d and r == {STARTUP}, f'esi at 0x5644fe1: {sorted(text(f.insns[a]) for a in d)} roots {r}')
    return {
        'fde': [h(STARTUP), h(STARTUP_END)],
        'chain_table': {'jump': h(TABLE_JMP), 'base': h(TABLE),
                        'arms_by_chain_byte': dict(zip(['0 Local', '1 Sandbox', '2 Testnet', '3 Mainnet'], arms))},
        'predecessors': preds,
        'explicit_arm': line(f, EXPLICIT, 0x5645405, 'explicit arm'),
        'sandbox_arm': line(f, 0x5645b1a, 0x5645b3f, 'Sandbox arm', {0x5645b2e}),
        'testnet_arm': line(f, 0x5645b41, 0x5645b68, 'Testnet arm', {0x5645b55}),
        'allocation_failure_exit': [text(f.insns[a]) for a in sorted(f.insns) if ALLOC_FAIL <= a < ALLOC_FAIL + 0x10],
        'builtin_join': line(f, BUILTIN, 0x5645b94, 'built-in join'),
        'shared_init': line(f, INIT, STOP, 'shared initialization'),
        'chain_register': [
            v.reg_hop(f, 0x564542d, 'rbp', ['0x5644fe1 mov ebp, esi'], 'the byte stored at config +0x42'),
            {'use': '0x5644fe1', 'reg': 'rsi', 'defs': [], 'roots': [h(STARTUP)],
             'meaning': 'esi arrives from the caller (second argument: the chain byte)'},
        ],
    }


# ---------------------------------------------------------------- 1. startup routes (emulated)
def startup_value(img, offsets, cap, length, chain):
    m = Probe(img)
    m.stops = (STOP,)
    heap = [x.HEAP_BASE + 0x1000]

    def alloc(mm):
        mm.regs[x.RAX] = heap[0]
        heap[0] += (mm.regs[x.RDI] + 15) & ~15

    def not_a_file(mm):
        mm.regs[x.RAX] = 0

    def free(_mm):
        pass

    for k, (slot, hook) in enumerate(((ALLOC_SLOT, alloc), (IS_FILE_SLOT, not_a_file), (FREE_SLOT, free))):
        mark = x.MARK_BASE + 0x100 * k
        m.memory.statics[slot] = mark
        m.slots[mark] = hook
    m.memory.reset()
    vec = x.HEAP_BASE + 0x100
    ptr = x.HEAP_BASE + ROOT_WORDS if length else 1
    m.memory.write(vec, 8, cap)
    m.memory.write(vec + 8, 8, ptr)
    m.memory.write(vec + 16, 8, length)
    if length:
        m.memory.put_bytes(x.HEAP_BASE + ROOT_WORDS, bytes(range(1, 4 * length + 1)))
    try:
        m.run(STARTUP, {x.RDI: x.HEAP_BASE + 0x400, x.RSI: chain, x.RDX: vec})
    except Stopped:
        pass
    except (x.Halt, x.Panicked) as exc:
        raise v.Fail(f'startup emulation stopped early: {exc}')
    else:
        raise v.Fail('startup returned before 0x5645449')
    sp = m.regs[x.RSP]
    raw = m.memory.bytes_at(sp + VARIANT, 0x50)
    c = CONFIG - VARIANT

    def q(off):
        return int.from_bytes(raw[c + off:c + off + 8], 'little')

    n, roots, reserved = offsets['n_gossip_peers'], offsets['root_node_ips'], offsets['reserved_peer_ips']
    root_len = q(roots + 0x10)
    words = m.memory.bytes_at(q(roots + 8), 4 * root_len) if root_len else b''
    return {
        'frame_rsp_0x120_0x170': raw.hex(),
        'variant_tag': int.from_bytes(raw[:8], 'little'),
        'n_gossip_peers_tag': q(n),
        'n_gossip_peers_payload_unwritten': raw[c + n + 8:c + n + 16] == UNWRITTEN * 8,
        'root_node_ips': {'cap': q(roots), 'len': root_len,
                          'ips': ['.'.join(str(b) for b in words[i:i + 4]) for i in range(0, len(words), 4)]},
        'reserved_peer_ips': {'root': q(reserved), 'height_unwritten': raw[c + reserved + 8:c + reserved + 16] == UNWRITTEN * 8,
                              'len': q(reserved + 0x10)},
        'try_new_peers': raw[c + offsets['try_new_peers']],
        'split_client_blocks': raw[c + offsets['split_client_blocks']],
        'chain': raw[c + offsets['chain']],
    }


STARTUP_CASES = [  # (route, rdx cap word, length, chain byte)
    ('explicit, three roots', 3, 3, 3),
    ('explicit, empty vector', 0, 0, 2),
    ('built-in Sandbox', 1 << 63, 0, 1),
    ('built-in Testnet', 1 << 63, 0, 2),
]
BUILTIN_IPS = {1: ['54.95.235.126'], 2: ['13.231.133.202', '54.249.160.165']}


def startup_vectors(img, offsets):
    out = []
    for route, cap, length, chain in STARTUP_CASES:
        got = startup_value(img, offsets, cap, length, chain)
        want_len = length if cap != 1 << 63 else len(BUILTIN_IPS[chain])
        need(got['variant_tag'] == 1, f'{route}: variant tag {got["variant_tag"]}')
        need(got['n_gossip_peers_tag'] == 0 and got['n_gossip_peers_payload_unwritten'],
             f'{route}: n_gossip_peers tag {got["n_gossip_peers_tag"]:#x}')
        need(got['root_node_ips']['len'] == want_len, f'{route}: root length {got["root_node_ips"]}')
        if cap == 1 << 63:
            need(got['root_node_ips']['ips'] == BUILTIN_IPS[chain] and got['root_node_ips']['cap'] == want_len,
                 f'{route}: built-in roots {got["root_node_ips"]}')
        else:
            need(got['root_node_ips']['cap'] == cap, f'{route}: explicit vector moved {got["root_node_ips"]}')
        need(got['reserved_peer_ips']['root'] == 0 and got['reserved_peer_ips']['len'] == 0,
             f'{route}: reserved set {got["reserved_peer_ips"]}')
        need(got['try_new_peers'] == 1 and got['split_client_blocks'] == 0,
             f'{route}: try_new_peers {got["try_new_peers"]} split_client_blocks {got["split_client_blocks"]}')
        need(got['chain'] == chain, f'{route}: chain byte {got["chain"]}')
        out.append({'route': route, 'rdx_cap_word': h(cap), 'chain_byte': chain, **got})
    return out


# ---------------------------------------------------------------- 2. admission threshold (emulated)
def admission_value(img, tag, payload):
    m = Probe(img)
    m.stops = (CLIPPED, UNCHANGED, AFTER_NONE)
    m.memory.reset()
    cfg = x.HEAP_BASE + 0x100
    m.memory.write(cfg, 8, tag)
    m.memory.write(cfg + 8, 8, payload)
    m.regs = [x.POISON] * 16
    m.regs[x.R14] = cfg
    m.regs[x.RSP] = x.STACK_TOP - 0x200
    pc = TAG_TEST
    try:
        for _ in range(32):
            pc = m.step(x.decode(m.read_code, pc))
    except Stopped as stop:
        return stop.args[0], m.memory.read(m.regs[x.RSP] + 0x70, 8)
    except (x.Halt, x.Panicked) as exc:
        raise v.Fail(f'admission emulation stopped early: {exc}')
    raise v.Fail(f'admission ({tag}, {payload:#x}) reached no threshold store')


ADMISSION_CASES = [(0, 0), (0, 500), (0, (1 << 64) - 1)] + [
    (1, p) for p in (0, 1, 7, 8, 9, 10, 99, 100, 101, 1 << 63, (1 << 64) - 1)]


def admission(elf, ext, img):
    rows = []
    for tag, payload in ADMISSION_CASES:
        stop, threshold = admission_value(img, tag, payload)
        want = 8 if tag == 0 else min(100, max(8, payload))
        need(threshold == want, f'admission ({tag}, {payload:#x}): threshold {threshold}, expected {want}')
        branch = AFTER_NONE if tag == 0 else UNCHANGED if payload == want else CLIPPED
        need(stop == branch, f'admission ({tag}, {payload:#x}): stopped before {h(stop)}, expected {h(branch)}')
        rows.append({'tag': tag, 'payload': str(payload), 'threshold': threshold, 'stopped_before': h(stop),
                     'branch': {CLIPPED: 'clipped (unequal)', UNCHANGED: 'unchanged (equal)',
                                AFTER_NONE: 'absent (store of 8)'}[stop]})
    need(ext.get(ADMIT) == ADMIT_END, 'admission FDE extent')
    g = v.Flow(elf, ADMIT, ADMIT_END, {})
    need(text(g.insns[NONE_STORE]) == '0x5a62c23 mov qword ptr [rsp + 0x70], 8', 'absent-count store')
    need([h(p) for p in g.preds(NONE_STORE)] == ['0x5a62b73'], 'the 8 is stored only after the tag test')
    need(text(g.insns[0x5a62b73]) == '0x5a62b73 je 0x5a62c23', 'tag test branch')
    return {
        'fde': [h(ADMIT), h(ADMIT_END)],
        'tag_test': [text(g.insns[a]) for a in (TAG_TEST, 0x5a62b73)],
        'clip': [text(g.insns[a]) for a in (0x5a62b79, 0x5a62b7d, 0x5a62b81, 0x5a62b86, 0x5a62b8a, 0x5a62b8e,
                                           0x5a62b93, CLAMP_STORE, 0x5a62b9c, 0x5a62b9f)],
        'absent_store': text(g.insns[NONE_STORE]),
        'vectors': rows,
    }


# ---------------------------------------------------------------- 3. reload move (static)
def reload_move(elf):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    code = elf.read(RELOAD_MOVE, RELOAD_MOVE_END - RELOAD_MOVE)
    got = [f'{h(i.address)} {i.mnemonic} {i.op_str}' for i in md.disasm(code, RELOAD_MOVE)]
    want = ['0x57d3140 mov rax, qword ptr [rsp + 0xc0]', '0x57d3148 mov qword ptr [rbx + 0x40], rax',
            '0x57d314c movups xmm0, xmmword ptr [rsp + 0x80]', '0x57d3154 movups xmm1, xmmword ptr [rsp + 0x90]',
            '0x57d315c movups xmm2, xmmword ptr [rsp + 0xa0]', '0x57d3164 movups xmm3, xmmword ptr [rsp + 0xb0]',
            '0x57d316c movups xmmword ptr [rbx + 0x30], xmm3', '0x57d3170 movups xmmword ptr [rbx + 0x20], xmm2',
            '0x57d3174 movups xmmword ptr [rbx + 0x10], xmm1', '0x57d3178 movups xmmword ptr [rbx], xmm0']
    need(got == want, f'reload move {got}')
    return {'instructions': got, 'meaning': 'decoded bytes rsp+0x80..+0xc8 -> tracker config +0x0..+0x48, '
                                            'n_gossip_peers Option (+0x0..+0x10) included'}


# ---------------------------------------------------------------- 4. census (static)
MOV8 = re.compile(rb'(?:\x41)?[\xb8-\xbf]\x08\x00\x00\x00')


def census(elf, fdes):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    text_sec = elf.secs['.text']
    tva, toff, tsz = text_sec[3], text_sec[4], text_sec[5]
    body = elf.data[toff:toff + tsz]
    spans = sorted((f['start'], f['end']) for f in fdes)
    starts = [s for s, _ in spans]
    cache, movs, near100, clamps = {}, 0, [], []
    for hit in MOV8.finditer(body):
        va = tva + hit.start()
        k = bisect.bisect_right(starts, va) - 1
        if k < 0 or not spans[k][0] <= va < spans[k][1]:
            continue
        span = spans[k]
        if span not in cache:
            cache[span] = list(md.disasm_lite(elf.data[toff + span[0] - tva:toff + span[1] - tva], span[0]))
        rows = cache[span]
        addrs = [r[0] for r in rows]
        j = bisect.bisect_left(addrs, va)
        if j >= len(addrs) or addrs[j] != va:
            continue                    # inside another instruction
        movs += 1
        window = rows[max(0, j - 6):j + 9]
        if not any(r[3].endswith(', 0x64') for r in window):
            continue
        near100.append(h(va))
        if any(r[2] in ('cmova', 'cmovae') for r in window) and any(r[2] in ('cmovb', 'cmovbe') for r in window):
            clamps.append(h(va))
    need(clamps == ['0x5a62b81'], f'8..100 clamps {clamps}')
    return {'mov_r32_8_at_instruction_boundaries': movs, 'with_0x64_operand_within_window': near100,
            'with_both_cmov_directions_too': clamps,
            'window': 'six instructions before to eight after the mov, in the containing FDE'}


# ---------------------------------------------------------------- driver
def derive(data, ext, fdes, authenticate=True):
    if authenticate:
        need(hashlib.sha256(data).hexdigest() == v.DIGEST, 'target digest')
    elf = v.Elf(data)
    img = x.Image(data)
    offsets = field_offsets()
    need(offsets == {'root_node_ips': 0x10, 'try_new_peers': 0x40, 'chain': 0x42, 'reserved_peer_ips': 0x28,
                     'n_gossip_peers': 0x0, 'split_client_blocks': 0x41}, f'field offsets {offsets}')
    return {
        'target': {'path': 'artifacts/node/115/hl-node', 'sha256': v.DIGEST, 'size': len(data)},
        'engine': {'path': str(ENGINE.relative_to(ROOT)), 'sha256': ENGINE_SHA256},
        'field_offsets': {'source': str(FIELDS.relative_to(ROOT)), 'sha256': FIELDS_SHA256,
                          'offsets': {k: h(o) for k, o in sorted(offsets.items())}},
        'startup_routes': routes(elf, ext),
        'startup_values': startup_vectors(img, offsets),
        'admission': admission(elf, ext, img),
        'reload_move': reload_move(elf),
        'census': census(elf, fdes) if authenticate else None,
    }


CONTROLS = [  # (VA, replacement bytes, substring of the expected rejection, what the mutation does)
    (0x5645403, 'b101', 'explicit, three roots: n_gossip_peers tag', 'explicit arm keeps a nonzero count tag'),
    (0x5645b7d, '01', 'built-in Sandbox: n_gossip_peers tag', 'built-in arm stores count tag 1'),
    (0x564542c, '01', 'split_client_blocks 1', 'shared init sets split_client_blocks'),
    (0x5645432, '00', 'chain byte', 'chain stored from the wrong register byte'),
    (0x5a62c28, '07', 'admission (0, 0x0): threshold 7', 'absent count stores 7'),
    (0x5a62b82, '09', 'admission (1, 0x0): threshold 9', 'lower clip 9'),
    (0x5a62b8f, '63', 'admission (1, 0x64): threshold 99', 'upper clip 99'),
    (0x5a62b88, '47', 'admission (1, 0x9): threshold 8', 'cmovae becomes cmova'),
    (0x5a62b72, '01', 'admission (0, 0x0): stopped before 0x5a62ba1', 'tag test compares with 1'),
    (0x57d3144, 'b8', 'reload move', 'reload copies from rsp+0xb8'),
]


def main():
    write = '--write' in sys.argv[1:]
    data = v.TARGET.read_bytes()
    _, fdes, _ = v.fde_extents(data)
    ext = {f['start']: f['end'] for f in fdes}
    records = derive(data, ext, fdes)
    elf = v.Elf(data)
    outcomes = []
    for va, patch, reason, what in CONTROLS:
        try:
            derive(v.mutated(data, elf, va, patch), ext, fdes, authenticate=False)
        except v.Fail as exc:
            need(reason in str(exc), f'control {va:#x} rejected for another reason: {exc}')
            outcomes.append({'va': h(va), 'patch': patch, 'mutation': what, 'rejected': str(exc)})
            continue
        raise v.Fail(f'control {va:#x} ({what}) was accepted')
    records['corruption_controls'] = outcomes
    out = json.dumps(records, indent=1, sort_keys=True) + '\n'
    if write:
        RECORDS.write_text(out)
    else:
        need(RECORDS.exists() and RECORDS.read_text() == out, 'records.json differs from the derived records')
    print(f'OK: authenticated {v.DIGEST[:16]}...; startup stores n_gossip_peers tag 0 on all '
          f'{len(STARTUP_CASES)} routes; admission: absent -> 8, Some(x) -> clamp(x, 8, 100) on '
          f'{len(ADMISSION_CASES)} vectors; reload moves 0x48 bytes; one 8..100 clamp in .text; '
          f'{len(outcomes)}/{len(CONTROLS)} corruption controls rejected')


if __name__ == '__main__':
    try:
        main()
    except v.Fail as exc:
        print(f'FAIL: {exc}')
        sys.exit(1)
