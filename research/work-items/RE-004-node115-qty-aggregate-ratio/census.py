#!/usr/bin/env python3
"""RE-004: node #115 quantity aggregate ratio, complete FDE twins `0x22f0280..0x22f046a` and `0x5afb3b0..0x5afb59a` (490 B each; l1/src/qtys/mod.rs:831:1 / 833:1 alerts) byte match.

Built from `#![forbid(unsafe_code)]` clean-room Rust with `rustc 1.95.0` ThinLTO (only external crate: tikv-jemallocator =0.6.0 as the global allocator; hl_qa_qtys is a first-party stand-in for the alert hook).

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
PREFIX = 'node115-re004-qtyagg-assets-'
CRATE = 'hl_qa_l1'
MIN_BYTES = 64
MIN_UNMASKED = 48
TOOLCHAIN = 'rustc 1.95.0 (59807616e 2026-04-14)'
PROFILE = (
    'cargo +1.95.0 build --release --target x86_64-unknown-linux-gnu --offline --locked; '
    'profile opt-level=3, overflow-checks=true, lto="thin", '
    '[profile.release.package.hl_qa_l1] codegen-units=256; tikv-jemallocator =0.6.0 global allocator; '
    'RUSTFLAGS="-C save-temps" only to retain post-LTO objects'
)

TARGET_SPECS = [
    (0x22f0280, "9aggregate", 'fn(&[Item 0x288 B]) -> Option<R>: None when empty; sums the (key, a, b) triple at item +0x258 over all items with two alerting saturating u64 adds (quantity alert GOT 0x64e4ea8, Locations l1/src/qtys/mod.rs:831:1 and 833:1), None on the first key mismatch (rotated slice position loop); None when a > b or a == 0; else writes [b / a, a, b, key] (RE-004 reconstruction; names inferred)', "l1/src/qtys/mod.rs"),
    (0x5afb3b0, "9aggregate", 'fn(&[Item 0x288 B]) -> Option<R>: None when empty; sums the (key, a, b) triple at item +0x258 over all items with two alerting saturating u64 adds (quantity alert GOT 0x64e4ea8, Locations l1/src/qtys/mod.rs:831:1 and 833:1), None on the first key mismatch (rotated slice position loop); None when a > b or a == 0; else writes [b / a, a, b, key] (RE-004 reconstruction; names inferred); twin of 0x22f0280 in another codegen unit', "l1/src/qtys/mod.rs"),
]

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


COPY_ID = 'node115-xcopy-5afb3b0'
COPY_EVIDENCE = 'research/work-items/RE-001-node115-exact-copy-registration/strict.json'


def registered_windows(doc, registry):
    """Require the original owner and its unique successor at the second extent."""
    first, retired = doc['windows']
    if (first['id'], retired['id']) != (PREFIX + '22f0280', PREFIX + '5afb3b0'):
        raise ValueError('Unexpected historical quantity aggregate IDs')
    ids = {first['id'], retired['id'], COPY_ID}
    hits = [w for w in registry['windows'] if w['target'] == 'node115' and (
        w['id'] in ids or any(w['start'] < r['end'] and r['start'] < w['end'] for r in (first, retired))
    )]
    hits = [w.get('prior_candidate', w) for w in hits]
    hits.sort(key=lambda w: w['start'])
    if len(hits) != 2 or hits[0] != first or hits[1]['id'] != COPY_ID:
        raise ValueError('Missing, duplicate or competing quantity aggregate owner')
    copy = hits[1]
    if (any(copy[k] != retired[k] for k in ('component', 'start', 'end', 'target_body_sha256'))
            or 'dependency' in copy or copy['evidence'] != COPY_EVIDENCE
            or copy['source_kind'] != 'compiled body of the source window, reused for an exact copy (equivalent callees and data)'
            or copy['source'] != dict(first['source'], length=490) or first['source'] != retired['source']):
        raise ValueError('Changed aggregate copy identity')

    def pinned(rel):
        raw = (ROOT / rel).read_bytes()
        if sha(raw) != registry['evidence_sha256'].get(rel):
            raise ValueError(f'Unpinned aggregate evidence: {rel}')
        return raw

    if json.loads(pinned(f'{REL}/windows.json')) != doc or sha(pinned(f'{REL}/bodies.bin')) != first['source']['body_sha256']:
        raise ValueError('Historical quantity aggregate evidence changed')
    strict = json.loads(pinned(COPY_EVIDENCE))
    pointer = copy['relocations']['pointer']
    if (strict['target_sha256'] != TARGET_SHA256 or copy['relocations']['path'] != COPY_EVIDENCE
            or len(pointer) != 3 or pointer[::2] != ['records', 'relocations']
            or type(pointer[1]) is not int or not 0 <= pointer[1] < len(strict['records'])):
        raise ValueError('Invalid aggregate copy pointer')
    row = strict['records'][pointer[1]]
    if (any(row[k] != copy[k] for k in ('component', 'source', 'start', 'end', 'target_body_sha256'))
            or row['origin'] != first['id'] or row['twin'] != first['id']
            or row['origin_start'] != first['start'] or row['twin_start'] != first['start']
            or row['source_body_sha256'] != first['source']['body_sha256'] or row['source_offset'] != 0
            or row['source_kind'] != first['source_kind'] or row['bytes'] != 490
            or row['relocations'] != doc['relocations'][1] or row['relocations'] != doc['relocations'][0]
            or not row['relocation_qualified'] or row['raw_equal_bytes'] != 469):
        raise ValueError('Unrelated aggregate copy record')
    return first, copy, row['referents']


def check_referents(data, text, doc, referents):
    # Each signed disp32 ends at offset+4. Decode the two ELF operands independently.
    pair = doc['windows']
    decoded = []
    for rel in doc['relocations'][0]:
        off = rel['offset']
        fields = [w['start'] + off + 4 for w in pair]
        decoded.append([off, 'd', *(va + struct.unpack('<i', tbytes(data, text, va - 4, va))[0]
                                    for va in fields)])
    if decoded != referents:
        raise ValueError('Quantity aggregate copy referents disagree with node #115')


def occupied_intervals():
    reg = load_registry(ROOT)
    iv = sorted(
        (w['start'], w['end'])
        for w in reg['windows']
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
    for obj in sorted(deps_dir.glob('hl_qa_bin-*.o')):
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
    relocations = []
    comparisons = []
    raw_total = 0
    bytes_total = 0

    for idx, (start, sym_substr, label, lead) in enumerate(TARGET_SPECS):
        if start not in fde_end:
            raise ValueError(f'{hex(start)} is not an exact .text FDE start')
        end = fde_end[start]
        sz = end - start
        if sz < MIN_BYTES:
            raise ValueError(f'{hex(start)} below minimum size {MIN_BYTES}')
        if overlaps(occ, start, end):
            raise ValueError(f'{hex(start)}..{hex(end)} overlaps existing byte-windows.json')
        tb = tbytes(data, text, start, end)
        cands = [f for f in funcs if sym_substr in f['symbol']]  # generic std instance: its symbol has no crate path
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
            'source_kind': 'first-party clean-room rebuild',
            'boundary_basis': (
                'Complete .eh_frame .text FDE matched to rustc 1.95.0 workspace ThinLTO '
                'independently authored l1 reconstruction (RE-004-node115-qty-aggregate-ratio)'
            ),
            'evidence': f'{REL}/README.md',
            'relocations': {
                'path': f'{REL}/windows.json',
                'pointer': ['relocations', idx],
            },
        }
        windows.append(win)
        relocations.append(fn['relocations'])
        comparisons.append({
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
        })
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
            'unique_bodies': len(body_offsets),
            'bytes': bytes_total,
            'raw_equal_bytes': raw_total,
            'relocation_bytes': sum(c['relocation_bytes'] for c in comparisons),
            'non_relocation_bytes': sum(c['non_relocation_bytes'] for c in comparisons),
            'bodies_bin_sha256': sha(bodies_bytes),
        },
        'windows': windows,
        'relocations': relocations,
        'comparisons': comparisons,
    }
    (HERE / 'windows.json').write_text(json.dumps(doc, indent=2) + '\n', encoding='utf-8')
    print(f'Generated {len(windows)} windows ({bytes_total} B, raw_equal={raw_total} B, '
          f'unique_bodies={len(body_offsets)}, bodies.bin={len(bodies_bytes)} B)')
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
    with tempfile.TemporaryDirectory(prefix='re004-qtyagg-rebuild-') as td:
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
        for w, fields, comparison in zip(doc['windows'], doc['relocations'], doc['comparisons'], strict=True):
            offset = w['source']['offset']
            body = bodies[offset:offset + w['end'] - w['start']]
            if not any(f['body'] == body and f['symbol'] == comparison['compiled_symbol']
                       and f['relocations'] == fields for f in funcs):
                raise ValueError(f'Offline rebuild did not reproduce symbol, body and relocations for {w["id"]}')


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
    seen_starts = set()
    prev_end = -1
    total_bytes = 0
    total_raw = 0

    for idx, w in enumerate(doc['windows']):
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

    if len(doc['windows']) != doc['summary']['windows'] or total_bytes != doc['summary']['bytes'] or total_raw != doc['summary']['raw_equal_bytes']:
        raise ValueError('Summary totals do not match verified windows')

    _, _, referents = registered_windows(doc, load_registry(ROOT))
    check_referents(data, text, doc, referents)
    if rebuild:
        rebuild_and_check(doc, bodies)

    if not quiet:
        print(f'Verified {len(doc["windows"])} historical assets FDE comparisons '
              f'({total_bytes} B, raw_equal={total_raw} B / {100.0*total_raw/total_bytes:.2f}%)')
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
