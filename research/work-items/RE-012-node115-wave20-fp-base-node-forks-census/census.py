#!/usr/bin/env python3
"""RE-012 Wave-20 `fp-base-node-forks` census: node #115 `base/src/l1_map` Entry/L1Map FDE byte matches.

Compiles harness/src/lib.rs (pure `#![forbid(unsafe_code)]` Rust, zero external crates) with
`rustc +1.95.0` and compares every `foundation_l1_map` generic body against complete node #115
`.eh_frame` `.text` FDE extents using tools/byte_progress.py::compare (relocation-qualified,
SHT_RELA kind/addend recorded).  A window is admitted only when:

* the compiled body and the FDE extent have identical length and compare() reports zero
  non-relocation differences;
* the target body carries a RIP-relative reference to an authenticated `.data.rel.ro`
  `core::panic::Location` whose file is `base/src/l1_map/entry.rs` (first-party attribution gate);
* the extent overlaps neither research/byte-windows.json nor another admitted window.

Modes:
  --generate   rebuild the harness, recompute matches, write bodies.bin + windows.json
  --verify     re-derive every window from bodies.bin + the target (no compiler needed)
  --rebuild    with --verify: also recompile the harness and require byte-identical bodies
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent


def find_repo_root(start: Path) -> Path:
    for p in (start, *start.parents):
        if (p / 'tools' / 'byte_progress.py').is_file() and (p / 'artifacts' / 'node' / '115' / 'hl-node').is_file():
            return p
    raise RuntimeError('repository root not found')


ROOT = find_repo_root(HERE)
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

WORK_ITEM = 'RE-012-node115-wave20-fp-base-node-forks-census'
PACKET_REL = f'research/work-items/{WORK_ITEM}'
TARGET_REL = 'artifacts/node/115/hl-node'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TARGET_SIZE = 105_896_032
ID_PREFIX = 'node115-w20-fp-base-node-forks-'
LOCATION_FILE = 'base/src/l1_map/entry.rs'
HARNESS_SRC = HERE / 'harness' / 'src' / 'lib.rs'
BODIES = HERE / 'bodies.bin'
WINDOWS = HERE / 'windows.json'
RUSTC = ['rustc', '+1.95.0', '--edition=2021', '--crate-type=lib', '--crate-name=foundation_l1_map',
         '-C', 'opt-level=3', '-C', 'overflow-checks=on', '-C', 'relocation-model=pie',
         '-C', 'lto=off', '-C', 'codegen-units=1', '--emit=obj']
SUPPORTED_RELOCS = (2, 4, 9, 41, 42)  # PC32, PLT32, GOTPCREL, GOTPCRELX, REX_GOTPCRELX
WINDOW_KEYS = ['id', 'label', 'component', 'target', 'start', 'end', 'target_body_sha256', 'source',
               'source_kind', 'boundary_basis', 'evidence', 'relocations']


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_target():
    data = (ROOT / TARGET_REL).read_bytes()
    if len(data) != TARGET_SIZE or sha(data) != TARGET_SHA256:
        raise SystemExit('node #115 target digest mismatch')
    secs = sections(data)
    text = next(s for s in secs if s['name'] == '.text')
    return data, secs, text


def text_fdes(data):
    _, fdes, _ = fde_extents(data)
    return {f['start']: f['end'] for f in fdes if f['section'] == '.text'}


def l1_map_locations(data, secs):
    """VA of every authenticated `.data.rel.ro` panic Location whose file is base/src/l1_map/entry.rs."""
    rodata = next(s for s in secs if s['name'] == '.rodata')
    datarelro = next(s for s in secs if s['name'] == '.data.rel.ro')
    reladyn = next(s for s in secs if s['name'] == '.rela.dyn')
    ro_va, ro_off, ro_end = rodata['address'], rodata['offset'], rodata['address'] + rodata['size']
    dr_va, dr_off, dr_end = datarelro['address'], datarelro['offset'], datarelro['address'] + datarelro['size']
    out = {}
    for pos in range(reladyn['offset'], reladyn['offset'] + reladyn['size'], 24):
        r_off, r_info, r_add = struct.unpack_from('<QQq', data, pos)
        if (r_info & 0xffffffff) != 8 or not (dr_va <= r_off <= dr_end - 24) or not (ro_va <= r_add < ro_end):
            continue
        flen, line, col = struct.unpack_from('<QII', data, dr_off + (r_off - dr_va) + 8)
        if not (6 <= flen <= 220) or r_add + flen > ro_end:
            continue
        raw = data[ro_off + (r_add - ro_va):ro_off + (r_add - ro_va) + flen]
        if raw.endswith(LOCATION_FILE.encode()):
            out[r_off] = f'{LOCATION_FILE}:{line}:{col}'
    return out


def location_refs(data, text, start, relocations, locs):
    t_va, t_off = text['address'], text['offset']
    found = []
    for r in relocations:
        if r['kind'] != 2:
            continue
        disp = struct.unpack_from('<i', data, t_off + (start - t_va) + r['offset'])[0]
        tva = start + r['offset'] + disp - r['addend']
        if tva in locs:
            found.append(locs[tva])
    return sorted(set(found))


def occupied_intervals():
    """Sorted node115 registry intervals plus a running maximum of their ends (handles nesting)."""
    reg = json.loads((ROOT / 'research' / 'byte-windows.json').read_text(encoding="utf-8"))
    # Pre-Wave-20 baseline: sibling Wave-20 packets are de-duplicated by
    # RE-001-node115-wave20-consolidation, which owns cross-packet overlap.
    iv = sorted((w['start'], w['end']) for w in reg['windows'] if w.get('target') == 'node115'
                and not w['id'].startswith('node115-w20-'))
    starts, maxend, m = [], [], -1
    for a, b in iv:
        m = max(m, b)
        starts.append(a)
        maxend.append(m)
    return starts, maxend


def overlaps(occ, s, e):
    import bisect
    starts, maxend = occ
    j = bisect.bisect_left(starts, e) - 1
    return j >= 0 and maxend[j] > s


def object_functions(obj: bytes):
    """Yield (symbol, body, relocations) for each function section of a relocatable ELF object."""
    e_shoff = struct.unpack_from('<Q', obj, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from('<HHH', obj, 58)
    shs = [struct.unpack_from('<IIQQQQIIQQ', obj, e_shoff + i * e_shentsize) for i in range(e_shnum)]
    sym_sh = next(s for s in shs if s[1] == 2)
    str_sh = shs[sym_sh[6]]
    rela = {s[7]: s for s in shs if s[1] == 4}
    names = {}
    for idx in range(sym_sh[5] // 24):
        st_name, st_info, _, st_shndx, st_value, st_size = struct.unpack_from('<IBBHQQ', obj, sym_sh[4] + idx * 24)
        if st_size == 0 or (st_info & 0xf) != 2 or st_shndx in (0, 0xffff) or st_shndx >= e_shnum:
            continue
        if st_value != 0 or st_size != shs[st_shndx][5]:
            continue
        off = str_sh[4] + st_name
        names.setdefault(st_shndx, obj[off:obj.index(b'\x00', off)].decode())
    for sec_i, name in sorted(names.items()):
        sh = shs[sec_i]
        if not sh[2] & 0x4:
            continue
        body = obj[sh[4]:sh[4] + sh[5]]
        rels = []
        if sec_i in rela:
            rsh = rela[sec_i]
            for pos in range(rsh[4], rsh[4] + rsh[5], 24):
                r_off, r_info, r_add = struct.unpack_from('<QQq', obj, pos)
                rels.append({'offset': r_off, 'width': 4, 'kind': r_info & 0xffffffff, 'addend': r_add})
        yield name, body, rels


def compile_harness(tmp: Path) -> bytes:
    out = tmp / 'foundation_l1_map.o'
    subprocess.run(RUSTC + ['-o', str(out), str(HARNESS_SRC)], check=True, capture_output=True)
    return out.read_bytes()


def role_of(symbol: str) -> str:
    for token, role in (('10or_default', 'Entry::or_default'), ('9or_insert', 'Entry::or_insert'),
                        ('12remove_entry', 'OccupiedEntry::remove_entry'), ('6remove', 'OccupiedEntry::remove'),
                        ('OccupiedEntry$LT$K$C$V$GT$6insert', 'OccupiedEntry::insert'),
                        ('OccupiedEntry$LT$K$C$V$GT$3get', 'OccupiedEntry::get'),
                        ('7get_mut', 'OccupiedEntry::get_mut'), ('8into_mut', 'OccupiedEntry::into_mut'),
                        ('3key', 'OccupiedEntry::key'), ('VacantEntry$LT$K$C$V$GT$6insert', 'VacantEntry::insert'),
                        ('L1Map$LT$K$C$V$GT$8insert_b', 'L1Map::insert (into_mut replace)'),
                        ('L1Map$LT$K$C$V$GT$6insert', 'L1Map::insert'), ('L1Map$LT$K$C$V$GT$5entry', 'L1Map::entry')):
        if token in symbol:
            return role
    return 'unknown'


def generate():
    data, secs, text = load_target()
    fdes = text_fdes(data)
    by_size = {}
    for s, e in fdes.items():
        by_size.setdefault(e - s, []).append(s)
    locs = l1_map_locations(data, secs)
    occ = occupied_intervals()
    t_va, t_off = text['address'], text['offset']
    with tempfile.TemporaryDirectory(prefix='re012-w20-') as td:
        obj = compile_harness(Path(td))
    taken = {}
    for name, body, rels in object_functions(obj):
        if 'foundation_l1_map' not in name or not any(t in name for t in ('Entry$LT$', 'L1Map$LT$')):
            continue
        if any(r['kind'] not in SUPPORTED_RELOCS for r in rels):
            continue
        for s in sorted(by_size.get(len(body), [])):
            e = fdes[s]
            if s in taken or overlaps(occ, s, e):
                continue
            tgt = data[t_off + s - t_va:t_off + e - t_va]
            try:
                res = compare(body, tgt, rels)
            except ValueError:
                continue
            if not res['relocation_qualified']:
                continue
            proof = location_refs(data, text, s, rels, locs)
            if not proof:
                continue
            taken[s] = (e, name, body, rels, res, proof)
    blob = bytearray()
    body_off = {}
    windows, records = [], []
    for i, s in enumerate(sorted(taken)):
        e, name, body, rels, res, proof = taken[s]
        h = sha(body)
        if h not in body_off:
            body_off[h] = len(blob)
            blob += body
        role = role_of(name)
        windows.append({
            'id': f'{ID_PREFIX}foundation-{s:x}',
            'label': f'foundation base/src/l1_map {role} monomorphization ({WORK_ITEM})',
            'component': 'foundation',
            'target': 'node115',
            'start': s,
            'end': e,
            'target_body_sha256': sha(data[t_off + s - t_va:t_off + e - t_va]),
            'source': {'path': f'{PACKET_REL}/bodies.bin', 'encoding': 'binary', 'offset': body_off[h], 'body_sha256': h},
            'source_kind': 'first-party clean-room rebuild',
            'boundary_basis': 'Exact node #115 .text .eh_frame FDE extent matched to rustc 1.95.0 opt-level=3 '
                              'overflow-checks PIE rebuild of the base/src/l1_map Entry/L1Map API (layout-equivalent K/V carriers)',
            'evidence': f'{PACKET_REL}/windows.json',
            'relocations': {'path': f'{PACKET_REL}/windows.json', 'pointer': ['records', i, 'relocations']},
        })
        records.append({'start': s, 'end': e, 'size': e - s, 'source_offset': body_off[h], 'source_body_sha256': h,
                        'role': role, 'compiled_symbol': name,
                        'raw_equal_bytes': res['raw_equal_bytes'], 'relocation_bytes': res['relocation_bytes'],
                        'non_relocation_differences': 0, 'location_proof': proof, 'relocations': rels})
    BODIES.write_bytes(bytes(blob))
    doc = {
        'schema_version': 1,
        'work_item': WORK_ITEM,
        'target': {'path': TARGET_REL, 'sha256': TARGET_SHA256, 'size': TARGET_SIZE},
        'toolchain': {'rustc': subprocess.run(['rustc', '+1.95.0', '--version'], capture_output=True, text=True).stdout.strip(),
                      'command': RUSTC + ['-o', '<tmp>/foundation_l1_map.o', 'harness/src/lib.rs']},
        'bodies': {'path': f'{PACKET_REL}/bodies.bin', 'size': len(blob), 'sha256': sha(bytes(blob)), 'unique_bodies': len(body_off)},
        'summary': {'windows': len(windows), 'bytes': sum(w['end'] - w['start'] for w in windows),
                    'raw_equal_bytes': sum(r['raw_equal_bytes'] for r in records),
                    'relocation_bytes': sum(r['relocation_bytes'] for r in records),
                    'non_relocation_differences': 0},
        'windows': windows,
        'records': records,
    }
    WINDOWS.write_text(json.dumps(doc, indent=1) + '\n', encoding="utf-8")
    print(f"generated {len(windows)} windows, {doc['summary']['bytes']} B, {len(body_off)} unique bodies")


def verify(rebuild: bool = False) -> dict:
    data, secs, text = load_target()
    fdes = text_fdes(data)
    locs = l1_map_locations(data, secs)
    occ = occupied_intervals()
    doc = json.loads(WINDOWS.read_text(encoding="utf-8"))
    blob = BODIES.read_bytes()
    assert doc['bodies']['sha256'] == sha(blob) and doc['bodies']['size'] == len(blob), 'bodies.bin digest'
    t_va, t_off = text['address'], text['offset']
    seen, total, raw = [], 0, 0
    ids = set()
    for i, (w, r) in enumerate(zip(doc['windows'], doc['records'])):
        assert list(w) == WINDOW_KEYS, f'window keys {w["id"]}'
        assert w['id'].startswith(ID_PREFIX) and w['id'] not in ids, w['id']
        ids.add(w['id'])
        assert w['target'] == 'node115' and w['component'] == 'foundation' and 'dependency' not in w
        s, e = w['start'], w['end']
        assert type(s) is int and type(e) is int and fdes.get(s) == e, f'not a complete FDE: {s:#x}'
        assert r['start'] == s and r['end'] == e
        assert (r['source_offset'], r['source_body_sha256']) == (w['source']['offset'], w['source']['body_sha256'])
        assert w['relocations'] == {'path': f'{PACKET_REL}/windows.json', 'pointer': ['records', i, 'relocations']}
        tgt = data[t_off + s - t_va:t_off + e - t_va]
        assert sha(tgt) == w['target_body_sha256'], f'target digest {s:#x}'
        src = w['source']
        body = blob[src['offset']:src['offset'] + (e - s)]
        assert src['path'] == f'{PACKET_REL}/bodies.bin' and src['encoding'] == 'binary'
        assert len(body) == e - s and sha(body) == src['body_sha256'], f'body digest {s:#x}'
        res = compare(body, tgt, r['relocations'])
        assert res['relocation_qualified'] and not res['non_relocation_difference_offsets'], f'compare {s:#x}'
        assert res['raw_equal_bytes'] == r['raw_equal_bytes']
        assert location_refs(data, text, s, r['relocations'], locs) == r['location_proof'] != [], f'location {s:#x}'
        assert not overlaps(occ, s, e), f'overlaps research/byte-windows.json {s:#x}'
        seen.append((s, e))
        total += e - s
        raw += res['raw_equal_bytes']
    seen.sort()
    for (a, b), (c, d) in zip(seen, seen[1:]):
        assert b <= c, f'internal overlap {a:#x}'
    assert doc['summary']['windows'] == len(seen) and doc['summary']['bytes'] == total and doc['summary']['raw_equal_bytes'] == raw
    if rebuild:
        with tempfile.TemporaryDirectory(prefix='re012-w20-v-') as td:
            obj = compile_harness(Path(td))
        built = {name: body for name, body, _ in object_functions(obj)}
        for w, r in zip(doc['windows'], doc['records']):
            b = built.get(r['compiled_symbol'])
            assert b is not None and sha(b) == w['source']['body_sha256'], f'rebuild mismatch {r["compiled_symbol"]}'
    return {'windows': len(seen), 'bytes': total, 'raw_equal_bytes': raw, 'unique_bodies': doc['bodies']['unique_bodies']}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--generate', action='store_true')
    ap.add_argument('--verify', action='store_true')
    ap.add_argument('--rebuild', action='store_true')
    a = ap.parse_args()
    if a.generate:
        generate()
    if a.verify or not a.generate:
        print(json.dumps(verify(rebuild=a.rebuild), sort_keys=True))
        print('VERIFY OK')


if __name__ == '__main__':
    main()
