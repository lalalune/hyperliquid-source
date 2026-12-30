#!/usr/bin/env python3
"""Which run mode of node #115 reaches which spawn_forever launch from the two startup futures.

Reuses the mode partition of RE-012-i3927-validator-gossip-fallback (pinned by SHA-256) for the
startup futures 0x2af0660 and 0x2cbbbe0. It checks that the six launches inside them lie in the
validator arm only, then follows direct calls and RELATIVE-slot calls transitively from each arm and
lists every edge into a launch entry. The binary is only read. Three corruption controls must fail.

    python3 research/work-items/RE-012-i3927-spawn-site-modes/verify.py [--write]
"""

import hashlib
import importlib.util
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
HELPER = ROOT / 'research/work-items/RE-012-i3927-validator-gossip-fallback/verify.py'
HELPER_SHA256 = 'c9a2365273347de059f0cdc56e952d67a47b19007f412ceb26a9e6ca11f82dc7'
if hashlib.sha256(HELPER.read_bytes()).hexdigest() != HELPER_SHA256:
    print(f'FAIL: helper {HELPER.relative_to(ROOT)} changed; re-pin HELPER_SHA256 after review')
    sys.exit(1)
_spec = importlib.util.spec_from_file_location('gossip_fallback', HELPER)
G = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(G)
H = G.H
Fail, need, Elf, decode, reach = G.Fail, G.need, G.Elf, G.decode, G.reach
x86 = H.x86

# Launch entries: the Tokio handoff, the thread launcher and the three slot-reached wrappers
# (RE-012-i3927-forever-service-census, RE-012-i3927-thread-forever-census).
LAUNCH = {0x15D6730: 'tokio_spawn_forever handoff', 0x15D63C0: 'thread_spawn_forever launcher',
          0x15D6310: 'struct wrapper', 0x15D6EF0: 'optional-name wrapper', 0x15D2FB0: 'launch-Once closure'}
# Launch sites inside the startup futures and what they start.
SITES = {
    0x2AF0660: {0x2AF26A2: 'call 0x15d6730: listening for incoming connections home_validator={}',
                0x2AF2F68: 'call 0x15d6730: consensus state',
                0x2AF28DD: 'slot 0x64e74b0 -> 0x5a79040: thread in_msg forwarder'},
    0x2CBBBE0: {0x2CBDD32: 'call 0x2a90fe0: listening for incoming connections home_validator={}',
                0x2CBE5B4: 'call 0x2a910c0: consensus state',
                0x2CBDF6D: 'slot 0x64e74b0 -> 0x5a79040: thread in_msg forwarder'},
}
# Edges into a launch entry found in each transitive closure (caller FDE, site, entry).
MODE2_HITS = {(0x15D6EF0, 0x15D6F1B, 0x15D6730), (0x5A81ED0, 0x5A81FA5, 0x15D6EF0), (0x5A81ED0, 0x5A82036, 0x15D6EF0)}
VALIDATOR_ONLY_HITS = {
    (0x2A90FE0, 0x2A91037, 0x15D6730), (0x2A910C0, 0x2A91117, 0x15D6730), (0x2E06E40, 0x2E0703A, 0x15D6EF0),
    (0x4FAF560, 0x4FAF847, 0x15D6730), (0x5A79040, 0x5A79285, 0x15D63C0), (0x5A79380, 0x5A79410, 0x15D6730),
    (0x5A7B160, 0x5A7B227, 0x15D6730), (0x5A7C7D0, 0x5A7CC6C, 0x15D6EF0), (0x5A7C7D0, 0x5A7CF8C, 0x15D6730),
    (0x5A7C7D0, 0x5A7D062, 0x15D6730), (0x5A7E360, 0x5A7E471, 0x15D6730),
}
# Direct launch calls in the arms themselves (not through a callee).
ARM_DIRECT = {0x2AF2F68, 0x2AF26A2}


def call_edges(elf, insns, lo, hi):
    """(site, target) for direct calls, direct jumps that leave [lo, hi) and for RIP-relative calls/jumps through a RELATIVE slot,
    plus the count of register and non-RELATIVE memory calls that are not followed."""
    out, unfollowed = [], 0
    for a, i in insns.items():
        if i.mnemonic not in ('call', 'jmp'):
            continue
        op = i.operands[0]
        if op.type == x86.X86_OP_IMM:
            if i.mnemonic == 'call' or not lo <= op.imm < hi:
                out.append((a, op.imm))
            continue
        if op.type == x86.X86_OP_MEM and op.mem.base == x86.X86_REG_RIP and op.mem.index == 0:
            t = elf.relative.get(a + i.size + op.mem.disp)
            if t is not None:
                out.append((a, t))
                continue
        if i.mnemonic == 'call':
            unfollowed += 1
    return out, unfollowed


class Closure:
    def __init__(self, elf, extents):
        self.elf, self.extents, self.cache = elf, extents, {}

    def body(self, fn):
        if fn not in self.cache:
            try:
                self.cache[fn] = call_edges(self.elf, decode(self.elf, fn, self.extents[fn]), fn, self.extents[fn])
            except Fail:
                self.cache[fn] = None
        return self.cache[fn]

    def walk(self, roots, stop_on=None):
        seen, todo, hits, unfollowed, undecoded = set(roots), list(roots), set(), 0, 0
        while todo:
            fn = todo.pop()
            got = self.body(fn)
            if got is None:
                undecoded += 1
                continue
            edges, n = got
            unfollowed += n
            for site, t in edges:
                if t in LAUNCH:
                    hits.add((fn, site, t))
                    if stop_on is not None and (fn, site, t) not in stop_on:
                        return seen, hits, unfollowed, undecoded
                if t not in seen and t in self.extents:
                    seen.add(t)
                    todo.append(t)
        return seen, hits, unfollowed, undecoded


def arms_of(elf, extents, lo):
    f = G.FUTURES[lo]
    hi = extents[lo]
    insns = decode(elf, lo, hi)
    need(insns[f['mode_cmp'][0]].mnemonic == 'cmp', f'mode test at {f["mode_cmp"][0]:#x}')
    out = {}
    for name in ('mode2', 'other'):
        arm, _, _ = reach(insns, lo, hi, [f[name]])
        states = G.stored_states(insns, arm, f['store'])
        closure, _ = G.resume_closure(elf, insns, lo, hi, f['table'], states.values())
        cl = arm | closure
        edges, unfollowed = call_edges(elf, {a: insns[a] for a in cl}, lo, hi)
        out[name] = dict(insns=cl, edges=edges, unfollowed=unfollowed)
    return out


def derive(data, extents, authenticate=True, full=True):
    if authenticate:
        need(hashlib.sha256(data).hexdigest() == G.DIGEST, 'target digest mismatch')
    elf = Elf(data)
    rec = {'target': {'path': 'artifacts/node/115/hl-node', 'sha256': G.DIGEST}, 'futures': {}}
    roots = {'mode2': set(), 'other': set()}
    for lo, sites in SITES.items():
        arms = arms_of(elf, extents, lo)
        row = {}
        for name, arm in arms.items():
            direct = sorted(s for s, t in arm['edges'] if t in LAUNCH)
            inside = sorted(s for s in sites if s in arm['insns'])
            if name == 'mode2':
                need(not inside, f'{lo:#x} mode-2 arm reaches launch sites {[hex(s) for s in inside]}')
                need(not direct, f'{lo:#x} mode-2 arm calls a launch entry at {[hex(s) for s in direct]}')
            else:
                need(inside == sorted(sites), f'{lo:#x} validator arm misses launch sites')
                need(set(direct) == ARM_DIRECT & set(sites), f'{lo:#x} validator arm direct launches {direct}')
            roots[name] |= {t for _, t in arm['edges'] if t in extents}
            row['run-non-validator (mode 2)' if name == 'mode2' else 'run-validator (other arm)'] = {
                'instructions_with_resumes': len(arm['insns']), 'launch_sites': [f'{s:#x}' for s in inside],
                'callees': len({t for _, t in arm['edges']}), 'unfollowed_calls': arm['unfollowed']}
        row['sites'] = {f'{s:#x}': what for s, what in sites.items()}
        rec['futures'][f'{lo:#x}'] = row
    if not full:
        return rec
    c = Closure(elf, extents)
    seen, hits, unfollowed, undecoded = c.walk(sorted(roots['mode2']), stop_on=MODE2_HITS)
    need(hits == MODE2_HITS, f'mode-2 closure launch edges {sorted((hex(a), hex(b), hex(t)) for a, b, t in hits)}')
    rec['mode2_closure'] = {'roots': len(roots['mode2']), 'functions': len(seen), 'unfollowed_calls': unfollowed,
                            'undecoded_functions': undecoded,
                            'launch_edges': [[f'{a:#x}', f'{b:#x}', LAUNCH[t]] for a, b, t in sorted(hits)]}
    vseen, vhits, vunf, vund = c.walk(sorted(roots['other']))
    need(vhits == MODE2_HITS | VALIDATOR_ONLY_HITS,
         f'validator closure launch edges {sorted((hex(a), hex(b), hex(t)) for a, b, t in vhits)}')
    rec['validator_closure'] = {'roots': len(roots['other']), 'functions': len(vseen), 'unfollowed_calls': vunf,
                                'undecoded_functions': vund,
                                'launch_edges_not_in_mode2': [[f'{a:#x}', f'{b:#x}', LAUNCH[t]]
                                                              for a, b, t in sorted(vhits - hits)]}
    return rec


def mutated(image, va, patch):
    elf = Elf(image)
    data = bytearray(image)
    off = elf.off(va, len(patch))
    data[off:off + len(patch)] = patch
    return bytes(data)


CONTROLS = [
    # From the helper's own controls: the mode-2 success path jumps into the validator arm.
    ('mode-2 success jumps into the validator arm', 0x2CBBDF6, b'\xe9' + struct.pack('<i', 0)),
    ('mode-2 arm call 0x2ac2bf0 -> thread launcher', 0x2AF07A5, b'\xe8' + struct.pack('<i', 0x15D63C0 - 0x2AF07AA)),
    # 0x2ac2bf0 is a callee of the mode-2 arm; its first call is moved to the thread launcher.
    ('mode-2 callee 0x2ac2bf0 calls the thread launcher', None, None),
]


def main():
    image = G.TARGET.read_bytes()
    need(hashlib.sha256(image).hexdigest() == G.DIGEST, 'target digest mismatch')
    _, fdes, _ = G.fde_extents(image)
    extents = {}
    for fde in fdes:
        extents.setdefault(fde['start'], fde['end'])
    rec = derive(image, extents)
    elf = Elf(image)
    callee = decode(elf, 0x2AC2BF0, extents[0x2AC2BF0])
    first = min(a for a, i in callee.items() if i.mnemonic == 'call' and i.size == 5 and i.bytes[0] == 0xE8)
    results = []
    for name, va, patch in CONTROLS:
        if va is None:
            va, patch = first, b'\xe8' + struct.pack('<i', 0x15D63C0 - (first + 5))
        try:
            derive(mutated(image, va, patch), extents, authenticate=False)
            outcome = 'ACCEPTED'
        except Fail as exc:
            outcome = f'rejected: {exc}'
        except Exception as exc:  # a corrupted image may break decoding itself
            outcome = f'rejected: {type(exc).__name__}: {exc}'
        results.append({'control': name, 'patch_va': f'{va:#x}', 'outcome': outcome})
        need(outcome != 'ACCEPTED', f'corruption control accepted: {name}')
    rec['corruption_controls'] = results
    text = json.dumps(rec, indent=1, sort_keys=True) + '\n'
    if '--write' in sys.argv:
        (HERE / 'records.json').write_text(text, encoding="utf-8")
    else:
        need((HERE / 'records.json').read_text(encoding="utf-8") == text, 'records.json differs from the re-derived records')
    m, v = rec['mode2_closure'], rec['validator_closure']
    print(f"OK: 6/6 startup-future launch sites on the validator arm only; mode-2 closure {m['functions']} functions, "
          f"{len(m['launch_edges'])} launch edges (nv_stream optional wrapper only); validator closure {v['functions']} "
          f"functions, {len(v['launch_edges_not_in_mode2'])} more launch edges; {len(results)}/{len(results)} controls rejected")


if __name__ == '__main__':
    try:
        main()
    except Fail as exc:
        print(f'FAIL: {exc}')
        sys.exit(1)
