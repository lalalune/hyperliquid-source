"""RE-001 / #3925: place the six relocations of the two node #115 SubAccountTracker lookup windows.

Windows: SubAccountTracker::master_lookup (0x366af60, 213 B, 4 slots) and
SubAccountTracker::is_sub_account (0x366b040, 134 B, 2 slots).

Every destination is bound from held-out evidence (registered non-vaults windows, .rela.dyn,
.data.rel.ro and direct call/lea sites outside the two windows) and frozen before the two
windows' target bytes are read. The unlinked relocation symbols come from the rustc 1.95.0
object of RE-007-node115-risk-exchange-vaults-logic-byte-matches (--recompile re-derives them).
"""
from __future__ import annotations

import argparse
import bisect
import hashlib
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PACKET = Path(__file__).resolve().parent
REL = 'research/work-items/RE-001-i3925-sub-account-lookup-relocations'
BIN = ROOT / 'artifacts/node/115/hl-node'
TARGET_SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
REBUILD = ROOT / 'research/work-items/RE-007-node115-risk-exchange-vaults-logic-byte-matches'
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress as bp  # noqa: E402
import vaults_registry_i3925 as vreg
from elf_index import sections  # noqa: E402

WINDOW_IDS = ('node115-fp-w7-vaults-366af60', 'node115-fp-w7-vaults-366b040')
SLOT_SYMBOLS = {
    ('node115-fp-w7-vaults-366af60', 107): ('R_X86_64_PLT32', 'main::hash_user'),
    ('node115-fp-w7-vaults-366af60', 121): ('R_X86_64_PLT32', 'main::safe_map_find'),
    ('node115-fp-w7-vaults-366af60', 194): ('R_X86_64_PC32', '.data.rel.ro..Lanon (bounds-check Location of entries[idx])'),
    ('node115-fp-w7-vaults-366af60', 209): ('R_X86_64_GOTPCREL', 'core::panicking::panic_bounds_check'),
    ('node115-fp-w7-vaults-366b040', 101): ('R_X86_64_PLT32', 'main::hash_user'),
    ('node115-fp-w7-vaults-366b040', 115): ('R_X86_64_PLT32', 'main::safe_map_find'),
}
ROLE = {'main::hash_user': 'indexmap_hash', 'main::safe_map_find': 'indexmap_core_get_index_of',
        'core::panicking::panic_bounds_check': 'got_panic_bounds_check'}
KEY_LO, KEY_HI, STRIDE_SHL = 0x08, 0x18, 4
GET_ENTRY_COL = 26
CALL_PAIR_WINDOW = 64
LOC_PAIR_WINDOW = 256


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


class Image:
    def __init__(self, data: bytes):
        self.data = data
        self.secs = sections(data)
        t = next(s for s in self.secs if s['name'] == '.text')
        self.tva, self.toff, self.tsz = t['address'], t['offset'], t['size']
        self.text = data[self.toff:self.toff + self.tsz]
        self.relative = {}
        rd = next(s for s in self.secs if s['name'] == '.rela.dyn')
        for i in range(0, rd['size'], 24):
            o, info, add = struct.unpack_from('<QQq', data, rd['offset'] + i)
            if info & 0xffffffff == 8:
                self.relative[o] = add

    def read(self, va: int, n: int) -> bytes:
        for s in self.secs:
            if s['type'] != 8 and s['address'] and s['address'] <= va and va + n <= s['address'] + s['size']:
                return self.data[s['offset'] + va - s['address']:s['offset'] + va - s['address'] + n]
        return b''

    def body(self, s: int, e: int) -> bytes:
        return self.text[s - self.tva:e - self.tva]

    def direct_calls(self):
        t, i = self.text, self.text.find(b'\xe8')
        while i != -1 and i + 5 <= len(t):
            yield self.tva + i, self.tva + i + 5 + struct.unpack_from('<i', t, i + 1)[0]
            i = t.find(b'\xe8', i + 1)

    def rip_leas(self, dests):
        t, out = self.text, {}
        for i in range(3, len(t) - 4):
            if t[i - 2] == 0x8d and t[i - 1] & 0xc7 == 0x05 and t[i - 3] & 0xf8 == 0x48:
                d = self.tva + i + 4 + struct.unpack_from('<i', t, i)[0]
                if d in dests:
                    out[self.tva + i - 3] = d
        return out


def capstone_text(code: bytes, va: int) -> list:
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    return [f'{i.mnemonic} {i.op_str}' for i in md.disasm(code, va)]


def has_layout(insns: list) -> dict:
    j = ' | '.join(insns)
    stride = any(a.startswith('lea ') and '*2]' in a.replace(' ', '') and b.startswith('shl ') and b.endswith(f', {STRIDE_SHL}')
                 for a, b in zip(insns, insns[1:]))
    return {'stride48': stride,
            'key_lo': any(i.startswith('movdqu ') and (f'+ {KEY_LO}]' in i or f'+ {KEY_LO:#x}]' in i) for i in insns),
            'key_hi': any(i.startswith('movd ') and (f'+ {KEY_HI}]' in i or f'+ {KEY_HI:#x}]' in i) for i in insns)}


def original(w: dict) -> dict:
    return w.get('prior_candidate', w)


def rel_rows(w: dict) -> list:
    r = original(w)['relocations']
    v = json.loads((ROOT / r['path']).read_text())
    for k in r['pointer']:
        v = v[k]
    return v


def src_body(w: dict) -> bytes:
    o = original(w)
    data = (ROOT / o['source']['path']).read_bytes()
    off = o['source'].get('offset', 0)
    b = data[off:off + w['end'] - w['start']]
    if not (sha(b) == o['source']['body_sha256']):
        raise AssertionError()
    return b


def bind(img: Image, vault_ws: list, held: list):
    """Phase 1: derive every role destination without reading the two vaults windows' bytes."""
    excl = [(w['start'], w['end']) for w in vault_ws]

    def outside(a):
        return not any(s <= a < e for s, e in excl)
    ev = {}
    raw_held = [w for w in held if w.get('relocations') is None
                and w.get('comparison_mode', 'offset-aligned') == 'offset-aligned']
    src_layout = {w['id']: has_layout(capstone_text(src_body(w), 0)) for w in vault_ws}
    ev['source_layout'] = src_layout
    if not (all(v['key_lo'] and v['key_hi'] for v in src_layout.values())):
        raise AssertionError(src_layout)
    if not (src_layout[WINDOW_IDS[0]]['stride48']):
        raise AssertionError(src_layout)
    gi = []
    for w in raw_held:
        if 'IndexMapCore' in w['label'] and 'get_index_of' in w['label']:
            lay = has_layout(capstone_text(img.body(w['start'], w['end']), w['start']))
            gi.append({'start': hex(w['start']), 'bytes': w['end'] - w['start'], 'component': w['component'], **lay})
    match = [g for g in gi if g['stride48'] and g['key_lo'] and g['key_hi']]
    ev['get_index_of_candidates'] = gi
    if not (len(match) == 1):
        raise AssertionError(match)
    get_index_of = int(match[0]['start'], 16)
    calls = sorted(c for c in img.direct_calls() if img.tva <= c[1] < img.tva + img.tsz)
    pair, n = {}, 0
    for idx, (a, d) in enumerate(calls):
        if d != get_index_of or not outside(a):
            continue
        n += 1
        prev = calls[idx - 1] if idx else None
        ok = prev and a - prev[0] <= CALL_PAIR_WINDOW and img.tva <= prev[1] < img.tva + img.tsz
        k = hex(prev[1]) if ok else None
        pair[k] = pair.get(k, 0) + 1
    ev['hash_pairing'] = {'held_out_get_index_of_call_sites': n, 'preceding_call_targets': pair}
    if not (len(pair) == 1 and None not in pair):
        raise AssertionError(pair)
    hash_fn = int(next(iter(pair)), 16)
    hw = [w for w in raw_held if w['start'] == hash_fn]
    if not (len(hw) == 1):
        raise AssertionError()
    ev['hash_window'] = {'start': hex(hash_fn), 'label': hw[0]['label'], 'component': hw[0]['component']}
    pb = [w for w in raw_held if w['label'].endswith('core9panicking18panic_bounds_check')]
    if not (len(pb) == 1):
        raise AssertionError()
    got = next(s for s in img.secs if s['name'] == '.got')
    slots = sorted(o for o, a in img.relative.items()
                   if a == pb[0]['start'] and got['address'] <= o < got['address'] + got['size'])
    if not (len(slots) == 1):
        raise AssertionError()
    ev['panic_bounds_check'] = {'function': hex(pb[0]['start']), 'label': pb[0]['label'], 'got_slot': hex(slots[0])}
    locs = []
    for o, a in sorted(img.relative.items()):
        hdr = img.read(o + 8, 16)
        if len(hdr) < 16:
            continue
        n_, line, col = struct.unpack('<QII', hdr)
        if 0 < n_ < 256 and img.read(a, n_).endswith(b'/indexmap/src/map.rs') and col == GET_ENTRY_COL:
            locs.append((o, line, col))
    refs = img.rip_leas({o for o, _, _ in locs})
    span = {}
    for site, d in refs.items():
        if outside(site):
            lo, hi, c = span.get(d, (site, site, 0))
            span[d] = (min(lo, site), max(hi, site), c + 1)
    rk = sorted(r for r in refs if outside(r))
    loc_pair = {}
    for a, d in calls:
        if d == get_index_of and outside(a):
            j = bisect.bisect_right(rk, a)
            k = hex(refs[rk[j]]) if j < len(rk) and rk[j] - a < LOC_PAIR_WINDOW else None
            loc_pair[k] = loc_pair.get(k, 0) + 1
    caller = vault_ws[0]['start']
    containing = [d for d, (lo, hi, _) in span.items() if lo <= caller <= hi]
    paired = [k for k in loc_pair if k]
    ev['location'] = {
        'candidates': [{'va': hex(o), 'line': ln, 'col': c, 'held_out_refs': span.get(o, (0, 0, 0))[2],
                        'ref_span': [hex(span[o][0]), hex(span[o][1])] if o in span else None}
                       for o, ln, c in locs],
        'span_containing_caller': [hex(d) for d in containing],
        'get_index_of_followed_by_location': loc_pair,
    }
    if not (len(containing) == 1 and paired == [hex(containing[0])]):
        raise AssertionError(ev['location'])
    dests = {'indexmap_hash': hash_fn, 'indexmap_core_get_index_of': get_index_of,
             'got_panic_bounds_check': slots[0], 'location': containing[0]}
    return dests, ev


def place(src: bytes, start: int, rows: list, preds: dict) -> bytes:
    b = bytearray(src)
    for r in rows:
        o = r['offset']
        if not (b[o:o + 4] == b'\0\0\0\0'):
            raise AssertionError()
        struct.pack_into('<i', b, o, preds[o] + r['addend'] - (start + o))
    return bytes(b)


def run(registry_path: Path):
    data = BIN.read_bytes()
    if not (sha(data) == TARGET_SHA):
        raise AssertionError()
    img = Image(data)
    registry = vreg.load(registry_path)
    vault_ws = sorted((w for w in registry['windows'] if w['id'] in WINDOW_IDS), key=lambda w: w['start'])
    held = [w for w in registry['windows'] if w['component'] != 'vaults']
    if not ([w['id'] for w in vault_ws] == list(WINDOW_IDS)):
        raise AssertionError()
    dests, ev = bind(img, vault_ws, held)
    frozen = {}
    for w in vault_ws:
        frozen[w['id']] = {r['offset']: dests[ROLE.get(SLOT_SYMBOLS[(w['id'], r['offset'])][1], 'location')]
                           for r in rel_rows(w)}
    frozen_digest = sha(json.dumps({k: sorted(v.items()) for k, v in frozen.items()}).encode())
    hb = img.body(dests['indexmap_hash'], dests['indexmap_hash'] + 363)
    hash_alts = sorted(w['start'] for w in held if w['end'] - w['start'] == len(hb) and w['start'] != dests['indexmap_hash']
                       and sum(x != y for x, y in zip(img.body(w['start'], w['end']), hb)) <= 4)
    ev['hash_near_identical_copies'] = [hex(a) for a in hash_alts]
    alt = {'indexmap_hash': hash_alts,
           'indexmap_core_get_index_of': [int(g['start'], 16) for g in ev['get_index_of_candidates']
                                          if int(g['start'], 16) != dests['indexmap_core_get_index_of']],
           'location': [int(c['va'], 16) for c in ev['location']['candidates'] if int(c['va'], 16) != dests['location']],
           'got_panic_bounds_check': [dests['got_panic_bounds_check'] - 8, dests['got_panic_bounds_check'] + 8]}
    placed, records = bytearray(), []
    for w in vault_ws:
        rows, src = rel_rows(w), src_body(w)
        tgt = img.body(w['start'], w['end'])
        if not (sha(tgt) == w['target_body_sha256']):
            raise AssertionError()
        before = bp.compare(src, tgt, rows)
        out = place(src, w['start'], rows, frozen[w['id']])
        after = bp.compare(out, tgt, [])
        plus8 = place(src, w['start'], rows, {o: d + 8 for o, d in frozen[w['id']].items()})
        alt_fail = alt_n = 0
        for r in rows:
            for a in alt[ROLE.get(SLOT_SYMBOLS[(w['id'], r['offset'])][1], 'location')]:
                p = dict(frozen[w['id']])
                p[r['offset']] = a
                alt_n += 1
                alt_fail += place(src, w['start'], rows, p) != tgt
        flips = 0
        for r in rows:
            f = bytearray(out)
            f[r['offset']] ^= 1
            flips += not bp.compare(bytes(f), tgt, [])['raw_equal']
        zeroed = bytearray(out)
        for r in rows:
            zeroed[r['offset']:r['offset'] + 4] = b'\0\0\0\0'
        records.append({
            'id': w['id'], 'label': w['label'], 'start': w['start'], 'end': w['end'], 'bytes': len(tgt),
            'target_body_sha256': w['target_body_sha256'], 'source_offset': len(placed),
            'source_body_sha256': sha(out), 'prior_source_body_sha256': sha(src),
            'prior_raw_equal_bytes': before['raw_equal_bytes'], 'placed_raw_equal_bytes': after['raw_equal_bytes'],
            'raw_equal': after['raw_equal'],
            'placed_relocations': [{'offset': r['offset'], 'kind': r['kind'], 'addend': r['addend'],
                                    'unlinked': SLOT_SYMBOLS[(w['id'], r['offset'])][1],
                                    'destination_va': hex(frozen[w['id']][r['offset']])} for r in rows],
            'controls': {'plus8_shift_fails': plus8 != tgt, 'alternative_destinations_tested': alt_n,
                         'alternative_destinations_failed': alt_fail, 'one_bit_flips_tested': len(rows),
                         'one_bit_flips_failed': flips, 'zeroing_recovers_unlinked': bytes(zeroed) == src},
        })
        placed += out
    comp = {
        'schema_version': 1, 'work_item': 'RE-001-i3925-sub-account-lookup-relocations', 'issue': 3925,
        'component': 'vaults', 'target': {'path': 'artifacts/node/115/hl-node', 'sha256': TARGET_SHA},
        'bindings': {k: hex(v) for k, v in dests.items()}, 'held_out_evidence': ev,
        'frozen_predictions_sha256': frozen_digest,
        'summary': {'windows': len(records), 'bytes': sum(r['bytes'] for r in records),
                    'relocations_placed': sum(len(r['placed_relocations']) for r in records),
                    'raw_equal_windows': sum(r['raw_equal'] for r in records),
                    'prior_raw_equal_bytes': sum(r['prior_raw_equal_bytes'] for r in records),
                    'placed_raw_equal_bytes': sum(r['placed_raw_equal_bytes'] for r in records)},
        'placed_bin_sha256': sha(bytes(placed)), 'records': records,
    }
    return bytes(placed), comp


def apply(registry_path: Path, comp: dict) -> None:
    reg = vreg.load(registry_path)
    new = []
    by = {r['id']: r for r in comp['records']}
    for i, w in enumerate(reg['windows']):
        if w['id'] not in by or 'prior_candidate' in w:
            continue
        r = by[w['id']]
        n = len(r['placed_relocations'])
        reg['windows'][i] = {
            'id': w['id'], 'label': w['label'], 'component': w['component'], 'target': w['target'],
            'start': w['start'], 'end': w['end'], 'target_body_sha256': w['target_body_sha256'],
            'source': {'path': f'{REL}/placed.bin', 'encoding': 'binary', 'offset': r['source_offset'],
                       'length': r['bytes'], 'body_sha256': r['source_body_sha256']},
            'source_kind': w['source_kind'],
            'boundary_basis': w['boundary_basis'] + f'; {n}/{n} relocations placed via {REL}',
            'evidence': f'{REL}/comparison.json', 'relocations': None, 'prior_candidate': w,
        }
        new.append(reg['windows'][i])
    for p in ('placed.bin', 'comparison.json'):
        reg['evidence_sha256'][f'{REL}/{p}'] = sha((PACKET / p).read_bytes())
    vreg.replace_windows(new, reg['evidence_sha256'])


def recompile() -> None:
    """Re-derive SLOT_SYMBOLS from a fresh rustc 1.95.0 object of the RE-007 rebuild."""
    with tempfile.TemporaryDirectory() as td:
        common = ['rustc', '+1.95.0', '--edition=2021', '-C', 'opt-level=3', '-C', 'overflow-checks=yes']
        subprocess.check_call(common + ['--crate-type=rlib', '-C', 'embed-bitcode=no',
                                        '-o', f'{td}/libstubs.rlib', str(REBUILD / 'stubs.rs')])
        subprocess.check_call(common + ['--crate-type=bin', '-C', 'relocation-model=pie', '-C', 'codegen-units=1',
                                        '--extern', f'stubs={td}/libstubs.rlib', '--emit=obj',
                                        '-o', f'{td}/main.o', str(REBUILD / 'main.rs')])
        dump = subprocess.check_output(['objdump', '-dr', '-C', f'{td}/main.o'], text=True)
    names = {'main::vault_master_lookup_213': WINDOW_IDS[0], 'main::vault_is_sub_account_134': WINDOW_IDS[1]}
    fn, seen = None, {}
    for line in dump.splitlines():
        if line.endswith('>:'):
            fn = names.get(line.split('<', 1)[1][:-2])
        elif fn and 'R_X86_64_' in line:
            parts = line.split()
            seen[(fn, int(parts[0].rstrip(':'), 16))] = (parts[1], parts[2])
    if not (set(seen) == set(SLOT_SYMBOLS)):
        raise AssertionError(sorted(seen))
    for key, (kind, sym) in SLOT_SYMBOLS.items():
        k2, s2 = seen[key]
        ok = s2.startswith('.data.rel.ro..Lanon') if sym.startswith('.data.rel.ro') else sym.split('::')[-1] in s2
        if not (k2 == kind and ok):
            raise AssertionError((key, seen[key]))
    print(f'RECOMPILE PASS: {len(SLOT_SYMBOLS)} unlinked relocation symbols re-derived from the rustc 1.95.0 object')


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--check', action='store_true')
    ap.add_argument('--apply', action='store_true', help='rewrite the two research/byte-windows.json entries')
    ap.add_argument('--recompile', action='store_true')
    ap.add_argument('--registry', type=Path, default=ROOT / 'research/byte-windows.json')
    a = ap.parse_args()
    if a.recompile:
        recompile()
    placed, comp = run(a.registry)
    blob = (json.dumps(comp, indent=2) + '\n').encode()
    s = comp['summary']
    print(f"sub-account lookups: {s['raw_equal_windows']}/{s['windows']} raw-equal, "
          f"{s['placed_raw_equal_bytes']}/{s['bytes']} B (was {s['prior_raw_equal_bytes']}), "
          f"{s['relocations_placed']} relocations; bindings {comp['bindings']}")
    if a.write:
        (PACKET / 'placed.bin').write_bytes(placed)
        (PACKET / 'comparison.json').write_bytes(blob)
    if a.check:
        if not ((PACKET / 'placed.bin').read_bytes() == placed):
            raise AssertionError('placed.bin differs')
        if not ((PACKET / 'comparison.json').read_bytes() == blob):
            raise AssertionError('comparison.json differs')
        print('CHECK PASS')
    if a.apply:
        apply(a.registry, comp)


if __name__ == '__main__':
    main()
