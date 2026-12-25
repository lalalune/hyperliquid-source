#!/usr/bin/env python3
"""RE-004 i3908 Batch 16: node #115 `assets` token flag map FDE byte matches.

Targets one active first-party FDE (618 B) and preserves one superseded 618 B
comparison as non-crediting lineage, built from `#![forbid(unsafe_code)]`
independently authored Rust with `rustc 1.95.0` ThinLTO.

Usage:
  --generate DEPS_DIR  rebuild bodies.bin + windows.json from post-ThinLTO objects
  --delta PATH         write byte-windows delta JSON for @git-sync integration
  --verify             verify committed bodies.bin + windows.json against node #115 (default)
  --rebuild            with --verify: rebuild harness offline into temp dir and require
                       byte-identical reproduction of every committed body
"""
import argparse
import bisect
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent


def find_repo_root(start):
    for p in (start, *start.parents):
        if (p / 'artifacts/node/115/hl-node').is_file() and (p / 'tools/byte_progress.py').is_file():
            return p
    raise SystemExit('Could not locate repository root')


ROOT = find_repo_root(HERE)
REL = HERE.relative_to(ROOT).as_posix()
TARGET = 'artifacts/node/115/hl-node'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PREFIX = 'node115-fp-i3908-b16-assets-'
CRATE = 'hl_i3908_b16_l1'
MIN_BYTES = 64
MIN_UNMASKED = 48
TOOLCHAIN = 'rustc 1.95.0 (59807616e 2026-04-14)'
PROFILE = (
    'cargo +1.95.0 build --release --target x86_64-unknown-linux-gnu --offline --locked; '
    'profile opt-level=3, overflow-checks=true, lto="thin", '
    '[profile.release.package.hl_i3908_b16_l1] codegen-units=2, [profile.release.package.hl_i3908_b16_one] codegen-units=1; tikv-jemallocator 0.6.0 global allocator from src/node115-risk-spot-keyed-refresh/vendor; '
    'RUSTFLAGS="-C save-temps" only to retain post-LTO objects'
)

# (start, compiled symbol substring, label, lead, sysroot dependency tag or None)
TARGET_SPECS = [
    (0x54c8710, 'set_flags_54c8710',
     'flags::set_flags_a (RE-004 i3908-b16 reconstruction; lead l1/src/spot_meta.rs)',
     'l1/src/spot_meta.rs:119:33, l1/src/spot_meta.rs:590:25', None),
    (0x54c8980, 'set_flags_54c8980',
     'flags::set_flags_b (RE-004 i3908-b16 reconstruction; lead l1/src/spot_meta.rs)',
     'l1/src/spot_meta.rs:119:33, l1/src/spot_meta.rs:590:25', None),
]

# The differing-callee census reviewed and registered the second FDE first.
# Retain its B16 comparison, but never stage a second owner for the same bytes.
SUPERSEDED_BY = {0x54c8980: 'node115-dcopy-54c8980'}
SUPERSESSION_REASON = (
    'Canonical differing-callee copy already owns this exact span; '
    'B16 retains only non-crediting lineage and comparison evidence.'
)
CANONICAL_EVIDENCE = 'research/work-items/RE-001-node115-exact-copy-registration/differing.json'

sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare, load_registry  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402


def sha(b):
    return hashlib.sha256(b).hexdigest()


def load_target():
    data = (ROOT / TARGET).read_bytes()
    if sha(data) != TARGET_SHA256:
        raise ValueError('target SHA-256 mismatch')
    text = next(s for s in sections(data) if s['name'] == '.text')
    _, fdes, _ = fde_extents(data)
    fde_end = {f['start']: f['end'] for f in fdes if f['section'] == '.text'}
    return data, text, fde_end


def tbytes(data, text, s, e):
    off = text['offset'] + s - text['address']
    return data[off:off + (e - s)]


def occupied_intervals():
    bw = load_registry(ROOT, 'research/byte-windows.json')
    iv = sorted(
        (w['start'], w['end'])
        for w in bw['windows']
        if w.get('target') == 'node115' and not w['id'].startswith(PREFIX)
    )
    merged = []
    for s, e in iv:
        if merged and s < merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], e))
        else:
            merged.append((s, e))
    return merged


def overlaps(occ, s, e):
    i = bisect.bisect_right(occ, (s, float('inf')))
    if i > 0 and occ[i - 1][1] > s:
        return True
    if i < len(occ) and occ[i][0] < e:
        return True
    return False


def parse_obj_funcs(obj_path: Path):
    data = obj_path.read_bytes()
    if len(data) < 64 or data[:4] != b'\x7fELF':
        return []
    e_shoff = struct.unpack_from('<Q', data, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from('<HHH', data, 58)
    if e_shoff == 0 or e_shnum == 0 or e_shnum == 0xffff:
        return []
    shdrs = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh = struct.unpack_from('<IIQQQQIIQQ', data, off)
        shdrs.append({
            'idx': i, 'name_off': sh[0], 'type': sh[1], 'flags': sh[2],
            'addr': sh[3], 'offset': sh[4], 'size': sh[5],
            'link': sh[6], 'info': sh[7], 'align': sh[8], 'entsize': sh[9],
        })
    symtab = next((s for s in shdrs if s['type'] == 2), None)
    if not symtab:
        return []
    symstr = data[shdrs[symtab['link']]['offset']:shdrs[symtab['link']]['offset'] + shdrs[symtab['link']]['size']]
    sym_rows = {}
    for i in range(symtab['size'] // 24):
        st_name, st_info, _st_other, st_shndx, st_value, st_size = struct.unpack_from(
            '<IBBHQQ', data, symtab['offset'] + i * 24)
        nm = symstr[st_name:symstr.index(b'\x00', st_name)].decode('utf-8', 'replace') if st_name < len(symstr) else ''
        sym_rows[i] = (nm, st_info & 0xf, st_shndx, st_value, st_size)
    relas = {}
    for s in shdrs:
        if s['type'] == 4:
            rows = []
            for j in range(s['size'] // 24):
                r_offset, r_info, r_addend = struct.unpack_from('<QQq', data, s['offset'] + j * 24)
                rows.append({
                    'offset': r_offset,
                    'kind': r_info & 0xffffffff,
                    'addend': r_addend,
                    'width': 4,
                })
            relas[s['info']] = rows
    funcs = []
    for _i, (nm, stype, shndx, val, sz) in sym_rows.items():
        if stype != 2 or sz == 0 or shndx >= len(shdrs):
            continue
        sec = shdrs[shndx]
        if not (sec['flags'] & 4):
            continue
        body = data[sec['offset'] + val:sec['offset'] + val + sz]
        frelas = sorted(
            [
                {'offset': r['offset'] - val, 'kind': r['kind'], 'addend': r['addend'], 'width': 4}
                for r in relas.get(shndx, [])
                if val <= r['offset'] < val + sz
            ],
            key=lambda x: x['offset'],
        )
        funcs.append({
            'obj': obj_path.name,
            'symbol': nm,
            'size': sz,
            'body': body,
            'relocations': frelas,
        })
    return funcs


def load_compiled_funcs(deps_dir: Path):
    funcs = []
    for obj in sorted(deps_dir.glob('hl_i3908_b16_bin-*.o')):
        funcs.extend(parse_obj_funcs(obj))
    if not funcs:
        raise ValueError(f'No post-ThinLTO objects found in {deps_dir}')
    return funcs


def generate(deps_dir: Path):
    data, text, fde_end = load_target()
    occ = occupied_intervals()
    funcs = load_compiled_funcs(deps_dir)

    bodies_buf = bytearray()
    body_offsets = {}
    windows = []
    superseded_windows = []
    relocations = []
    comparisons = []
    active_comparisons = []
    raw_total = 0
    bytes_total = 0

    for idx, (start, sym_substr, label, lead, dependency) in enumerate(TARGET_SPECS):
        if start not in fde_end:
            raise ValueError(f'{hex(start)} is not an exact .text FDE start')
        end = fde_end[start]
        sz = end - start
        if sz < MIN_BYTES:
            raise ValueError(f'{hex(start)} below minimum size {MIN_BYTES}')
        if start not in SUPERSEDED_BY and overlaps(occ, start, end):
            raise ValueError(f'{hex(start)}..{hex(end)} overlaps existing byte-windows.json')
        tb = tbytes(data, text, start, end)
        cands = [f for f in funcs if sym_substr in f['symbol'] and (dependency or CRATE in f['symbol'])]
        if not cands:
            raise ValueError(f'Compiled symbol matching {sym_substr} not found in {deps_dir}')
        matched = None
        for fn in cands:
            if fn['size'] != sz:
                continue
            res = compare(fn['body'], tb, fn['relocations'])
            if res['relocation_qualified'] and res['non_relocation_bytes'] >= MIN_UNMASKED:
                matched = (fn, res)
                break
        if matched is None:
            raise ValueError(f'No exact relocation-qualified match for {hex(start)} ({sym_substr}, target {sz} B)')
        fn, res = matched
        bsha = sha(fn['body'])
        if bsha not in body_offsets:
            body_offsets[bsha] = len(bodies_buf)
            bodies_buf.extend(fn['body'])
        boff = body_offsets[bsha]

        wid = f'{PREFIX}{start:x}'
        win = {
            'id': wid,
            'label': label,
            'component': 'assets',
            'target': 'node115',
            'start': start,
            'end': end,
            'target_body_sha256': sha(tb),
            'source': {
                'path': f'{REL}/bodies.bin',
                'encoding': 'binary',
                'offset': boff,
                'body_sha256': bsha,
            },
            'source_kind': 'sysroot-crate rebuild' if dependency else 'first-party clean-room rebuild',
            'boundary_basis': (
                'Complete .eh_frame .text FDE matched to rustc 1.95.0 workspace ThinLTO '
                'independently authored l1 reconstruction (RE-004-i3908-b16-token-flag-maps)'
            ),
            'evidence': f'{REL}/README.md',
            'relocations': {
                'path': f'{REL}/windows.json',
                'pointer': ['relocations', idx],
            },
        }
        if dependency:
            win['dependency'] = dependency
        comparison = {
            'id': wid,
            'start_hex': hex(start),
            'end_hex': hex(end),
            'lead': lead,
            'compiled_symbol': fn['symbol'],
            'bytes': res['bytes'],
            'raw_equal_bytes': res['raw_equal_bytes'],
            'relocation_bytes': res['relocation_bytes'],
            'non_relocation_bytes': res['non_relocation_bytes'],
            'relocation_count': len(fn['relocations']),
            'raw_equal': res['raw_equal'],
            'relocation_qualified': res['relocation_qualified'],
            'raw_difference_offsets': res['raw_difference_offsets'],
            'non_relocation_difference_offsets': res['non_relocation_difference_offsets'],
        }
        relocations.append(fn['relocations'])
        comparisons.append(comparison)
        if start in SUPERSEDED_BY:
            win['superseded_by'] = SUPERSEDED_BY[start]
            win['superseded_by_evidence'] = CANONICAL_EVIDENCE
            win['supersession_reason'] = SUPERSESSION_REASON
            superseded_windows.append(win)
        else:
            windows.append(win)
            active_comparisons.append(comparison)
            raw_total += res['raw_equal_bytes']
            bytes_total += res['bytes']

    bodies_bytes = bytes(bodies_buf)
    (HERE / 'bodies.bin').write_bytes(bodies_bytes)
    doc = {
        'schema_version': 1,
        'work_item': HERE.name,
        'component': 'assets',
        'target': {
            'path': TARGET,
            'sha256': TARGET_SHA256,
            'size': len(data),
        },
        'toolchain': TOOLCHAIN,
        'profile': PROFILE,
        'summary': {
            'windows': len(windows),
            'superseded_windows': len(superseded_windows),
            'unique_bodies': len(body_offsets),
            'bytes': bytes_total,
            'superseded_bytes': sum(w['end'] - w['start'] for w in superseded_windows),
            'raw_equal_bytes': raw_total,
            'relocation_bytes': sum(c['relocation_bytes'] for c in active_comparisons),
            'non_relocation_bytes': sum(c['non_relocation_bytes'] for c in active_comparisons),
            'bodies_bin_sha256': sha(bodies_bytes),
        },
        'windows': windows,
        'superseded_windows': superseded_windows,
        'relocations': relocations,
        'comparisons': comparisons,
    }
    (HERE / 'windows.json').write_text(json.dumps(doc, indent=2) + '\n', encoding='utf-8')
    print(f'Generated {len(windows)} active windows ({bytes_total} B, raw_equal={raw_total} B), '
          f'{len(superseded_windows)} superseded; unique_bodies={len(body_offsets)}, '
          f'bodies.bin={len(bodies_bytes)} B')
    return doc, bodies_bytes


def write_delta(delta_path: Path):
    doc = json.loads((HERE / 'windows.json').read_text(encoding='utf-8'))
    readme_bytes = (HERE / 'README.md').read_bytes()
    bodies_bytes = (HERE / 'bodies.bin').read_bytes()
    win_bytes = (HERE / 'windows.json').read_bytes()
    delta = {
        'schema_version': 1,
        'work_item': HERE.name,
        'component': 'assets',
        'issue': 3908,
        'evidence_sha256': {
            f'{REL}/README.md': sha(readme_bytes),
            f'{REL}/bodies.bin': sha(bodies_bytes),
            f'{REL}/windows.json': sha(win_bytes),
        },
        'windows': doc['windows'],
    }
    delta_path.parent.mkdir(parents=True, exist_ok=True)
    delta_path.write_text(json.dumps(delta, indent=2) + '\n', encoding='utf-8')
    print(f'Wrote delta with {len(delta["windows"])} windows to {delta_path}')


def rebuild_and_check(doc, bodies):
    with tempfile.TemporaryDirectory(prefix='i3908-b16-rebuild-') as td:
        env = os.environ.copy()
        env['CARGO_TARGET_DIR'] = td
        env['CARGO_BUILD_JOBS'] = '4'
        env['RUSTFLAGS'] = '-C save-temps'
        subprocess.run(
            [
                'cargo', '+1.95.0', 'build', '--release',
                '--target', 'x86_64-unknown-linux-gnu', '--offline', '--locked',
                '--manifest-path', str(HERE / 'harness/Cargo.toml'),
            ],
            check=True,
            env=env,
        )
        deps_dir = Path(td) / 'x86_64-unknown-linux-gnu/release/deps'
        funcs = load_compiled_funcs(deps_dir)
        by_sha = {sha(f['body']): f for f in funcs}
        for w in doc['windows'] + doc['superseded_windows']:
            want = w['source']['body_sha256']
            if want not in by_sha:
                raise ValueError(f'Offline rebuild did not reproduce body {want} for {w["id"]}')


def verify_superseded(doc, bodies, data, text, fde_end):
    rows = doc.get('superseded_windows')
    if not isinstance(rows, list) or {w['start'] for w in rows} != set(SUPERSEDED_BY):
        raise ValueError('Superseded B16 lineage must contain exactly the canonical duplicate span')
    registry = load_registry(ROOT, 'research/byte-windows.json')['windows']
    for w in rows:
        s, e = w['start'], w['end']
        canonical_id = SUPERSEDED_BY[s]
        if w['id'] != f'{PREFIX}{s:x}' or w['superseded_by'] != canonical_id:
            raise ValueError(f'Invalid supersession lineage for {w["id"]}')
        if w['superseded_by_evidence'] != CANONICAL_EVIDENCE or w['supersession_reason'] != SUPERSESSION_REASON:
            raise ValueError(f'Missing canonical evidence lineage for {w["id"]}')
        if fde_end.get(s) != e:
            raise ValueError(f'Superseded window {w["id"]} is not its original exact FDE')
        tb = tbytes(data, text, s, e)
        if sha(tb) != w['target_body_sha256']:
            raise ValueError(f'Superseded target digest mismatch for {w["id"]}')
        boff = w['source']['offset']
        sb = bodies[boff:boff + e - s]
        if len(sb) != e - s or sha(sb) != w['source']['body_sha256']:
            raise ValueError(f'Superseded source body mismatch for {w["id"]}')
        pointer = w['relocations']['pointer']
        if w['relocations']['path'] != f'{REL}/windows.json' or len(pointer) != 2 or pointer[0] != 'relocations':
            raise ValueError(f'Invalid superseded relocation pointer for {w["id"]}')
        rels = doc['relocations'][pointer[1]]
        if not compare(sb, tb, rels)['relocation_qualified']:
            raise ValueError(f'Superseded comparison no longer qualifies for {w["id"]}')
        canonical = [x for x in registry if x['id'] == canonical_id]
        if len(canonical) != 1:
            raise ValueError(f'Canonical owner {canonical_id} must occur exactly once')
        c = canonical[0]
        if (c['start'], c['end'], c['target_body_sha256']) != (s, e, w['target_body_sha256']):
            raise ValueError(f'Canonical owner extent/digest changed for {canonical_id}')
        cur = c
        while cur.get('evidence') != CANONICAL_EVIDENCE and 'prior_candidate' in cur:
            cur = cur['prior_candidate']
        if cur['source']['body_sha256'] != w['source']['body_sha256'] or cur['evidence'] != CANONICAL_EVIDENCE:
            raise ValueError(f'Canonical owner source/evidence changed for {canonical_id}')
        if any(x['id'] == w['id'] for x in registry):
            raise ValueError(f'Superseded B16 window must not receive active registry credit: {w["id"]}')
        comparison = [x for x in doc['comparisons'] if x['id'] == w['id']]
        if len(comparison) != 1 or comparison[0]['non_relocation_difference_offsets']:
            raise ValueError(f'Missing preserved comparison evidence for {w["id"]}')
    if doc['summary'].get('superseded_windows') != len(rows):
        raise ValueError('Superseded summary count mismatch')
    if doc['summary'].get('superseded_bytes') != sum(w['end'] - w['start'] for w in rows):
        raise ValueError('Superseded summary byte count mismatch')


def verify(doc=None, bodies=None, rebuild=False, quiet=False):
    if doc is None:
        doc = json.loads((HERE / 'windows.json').read_text(encoding='utf-8'))
    if bodies is None:
        bodies = (HERE / 'bodies.bin').read_bytes()
    if doc['target']['sha256'] != TARGET_SHA256:
        raise ValueError('Document target SHA-256 mismatch')
    if sha(bodies) != doc['summary']['bodies_bin_sha256']:
        raise ValueError('bodies.bin SHA-256 mismatch')

    data, text, fde_end = load_target()
    occ = occupied_intervals()
    seen_starts = set()
    prev_end = -1
    total_bytes = 0
    total_raw = 0

    specs = {spec[0]: spec[4] for spec in TARGET_SPECS}
    for idx, w in enumerate(doc['windows']):
        if w['start'] not in specs or w['start'] in SUPERSEDED_BY or w.get('dependency') != specs[w['start']]:
            raise ValueError(f'Unexpected active start or dependency tag in {w["id"]}')
        if w['component'] != 'assets' or w['target'] != 'node115':
            raise ValueError(f'Unexpected component/target in {w["id"]}')
        if not w['id'].startswith(PREFIX):
            raise ValueError(f'Unexpected window prefix in {w["id"]}')
        s, e = w['start'], w['end']
        if s < prev_end:
            raise ValueError(f'Windows not sorted/disjoint at {w["id"]}')
        prev_end = e
        if s in seen_starts:
            raise ValueError(f'Duplicate start {hex(s)}')
        seen_starts.add(s)
        if fde_end.get(s) != e:
            raise ValueError(f'Window {w["id"]} ({hex(s)}..{hex(e)}) is not an exact .eh_frame .text FDE')
        if overlaps(occ, s, e):
            raise ValueError(f'Window {w["id"]} overlaps existing registry entry')
        tb = tbytes(data, text, s, e)
        if sha(tb) != w['target_body_sha256']:
            raise ValueError(f'Target digest mismatch for {w["id"]}')
        sz = e - s
        boff = w['source']['offset']
        sb = bodies[boff:boff + sz]
        if len(sb) != sz or sha(sb) != w['source']['body_sha256']:
            raise ValueError(f'Source body digest/extent mismatch for {w["id"]}')
        rels = doc['relocations'][idx]
        res = compare(sb, tb, rels)
        if not res['relocation_qualified']:
            raise ValueError(f'Non-relocation mismatch in {w["id"]}: {res["non_relocation_difference_offsets"][:8]}')
        if res['non_relocation_bytes'] < MIN_UNMASKED:
            raise ValueError(f'Too few non-relocation bytes in {w["id"]}')
        total_bytes += res['bytes']
        total_raw += res['raw_equal_bytes']

    if seen_starts != set(specs) - set(SUPERSEDED_BY):
        raise ValueError('The distinct active B16 FDE must be retained')
    if len(doc['windows']) != doc['summary']['windows'] or total_bytes != doc['summary']['bytes'] or total_raw != doc['summary']['raw_equal_bytes']:
        raise ValueError('Summary totals do not match verified windows')
    verify_superseded(doc, bodies, data, text, fde_end)

    if rebuild:
        rebuild_and_check(doc, bodies)

    if not quiet:
        print(f'Verified {len(doc["windows"])} active complete FDEs, {sum("dependency" not in w for w in doc["windows"])} first-party '
              f'({total_bytes} B, raw_equal={total_raw} B / {100.0*total_raw/total_bytes:.2f}%), '
              f'{len(doc["superseded_windows"])} canonical supersession')
    return len(doc['windows']), total_bytes, total_raw


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--generate', type=Path)
    ap.add_argument('--delta', type=Path)
    ap.add_argument('--verify', action='store_true')
    ap.add_argument('--rebuild', action='store_true')
    args = ap.parse_args()
    if args.generate:
        generate(args.generate)
    if args.delta:
        write_delta(args.delta)
    if args.verify or (not args.generate and not args.delta):
        verify(rebuild=args.rebuild)


if __name__ == '__main__':
    main()
