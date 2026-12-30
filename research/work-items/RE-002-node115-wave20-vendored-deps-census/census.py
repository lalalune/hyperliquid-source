#!/usr/bin/env python3
"""Wave-20 vendored-deps census for node #115: generate and verify complete-FDE
byte windows compiled from unmodified crates.io sources (indexmap 2.7.1,
hashbrown 0.15.2, foldhash 0.1.5 and locked transitives) under rustc 1.95.0,
opt-level=3, overflow-checks, lto="thin", tikv-jemallocator =0.6.0.

  python3 census.py --generate <cargo deps dir>   # writes windows.json + bodies.bin
  python3 census.py --verify [--rebuild]          # re-derives every window; fails on mismatch

Every window is dependency-tagged ("vendored-crates"); no first-party credit.
"""
import argparse
import bisect
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import shutil
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent


def find_repo_root(start: Path) -> Path:
    for p in (start, *start.parents):
        if (p / 'artifacts/node/115/hl-node').is_file() and (p / 'tools/byte_progress.py').is_file():
            return p
    raise SystemExit('Could not locate hyperliquid-source repository root')


ROOT = find_repo_root(HERE)
REL = HERE.relative_to(ROOT).as_posix()
TARGET = 'artifacts/node/115/hl-node'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
WINDOW_PREFIX = 'node115-w20-vendored-deps-'
HARNESS_DIR = HERE / 'harness'
HARNESS_PREFIX = 'hl_w20_vd_'  # harness lib/bin crates (several independent ThinLTO programs)
MIN_BYTES = 48
MIN_UNMASKED_BYTES = 32
SUPPORTED_RELOCS = (2, 4, 9, 41, 42)  # PC32, PLT32, GOTPCREL, GOTPCRELX, REX_GOTPCRELX
BOUNDARY_BASIS = ('Complete .eh_frame .text FDE matched to rustc 1.95.0 workspace ThinLTO rebuild of '
                  'unmodified crates.io indexmap 2.7.1 / hashbrown 0.15.2 (Wave-20 vendored-deps census) '
                  'with PIE .data.rel.ro Location gate')

sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402
from byte_progress import compare  # noqa: E402


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_licenses():
    out = {}
    for k, v in json.loads((HERE / 'licenses.json').read_text(encoding="utf-8")).items():
        name, ver = k.rsplit(' ', 1)
        out[name.replace('-', '_')] = (name, ver, v)
    return out


LICENSES = load_licenses()

# Mangled outer type of a drop_in_place<...> shim -> owning crate ident.
_DROP_OWNER = re.compile(r'drop_in_place\$LT\$(?:core\.\.option\.\.Option\$LT\$)?([a-z0-9_]+)\.\.')
# Drop glue is credited without a Location only for container types whose glue embeds
# crate-specific code (indexmap's RawTable<usize> index table / hashbrown's own tables and
# scope guards). Glue of plain element types (e.g. indexmap::Bucket<K, V>) is layout-generic
# and indistinguishable from any struct with the same owned fields, so it is never credited.
_DROP_DISTINCTIVE = re.compile(
    r'drop_in_place\$LT\$(?:core\.\.option\.\.Option\$LT\$)?'
    r'(?:indexmap\.\.map\.\.IndexMap\$LT\$|indexmap\.\.map\.\.core\.\.IndexMapCore\$LT\$|'
    r'indexmap\.\.set\.\.IndexSet\$LT\$|hashbrown\.\.raw\.\.RawTable\$LT\$|hashbrown\.\.scopeguard\.\.)')


def symbol_owner(sym: str):
    """Owning crate ident of a mangled symbol (outer type for drop glue), or None."""
    if 'drop_in_place' in sym:
        m = _DROP_OWNER.search(sym)
        return m.group(1) if m else None
    m_lt = re.match(r'^_ZN\d+_\$LT\$([^$]+)', sym)
    if m_lt:
        return m_lt.group(1).split('..', 1)[0]
    m_zn = re.match(r'^_ZN(\d+)([A-Za-z0-9_]+)', sym)
    return m_zn.group(2)[:int(m_zn.group(1))] if m_zn else None


def classify_symbol(sym: str):
    """Return (crate, version, license) for a dependency-owned symbol, else None."""
    if re.match(r'^_ZN\d+hl_w20_vd_', sym):
        return None
    first = symbol_owner(sym)
    if first is None or first.startswith(HARNESS_PREFIX) or first not in LICENSES:
        return None
    return LICENSES[first]


def drop_glue_needs_location(sym: str) -> bool:
    return 'drop_in_place' in sym and not _DROP_DISTINCTIVE.search(sym)


def object_functions(obj: bytes):
    """Yield (names, body, [(offset, type, addend)]) per function section of a relocatable ELF."""
    if obj[:4] != b'\x7fELF':
        return
    e_shoff = struct.unpack_from('<Q', obj, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from('<HHH', obj, 58)
    sh0 = struct.unpack_from('<IIQQQQIIQQ', obj, e_shoff)
    if e_shnum == 0:
        e_shnum = sh0[5]
    shs = [struct.unpack_from('<IIQQQQIIQQ', obj, e_shoff + i * e_shentsize) for i in range(e_shnum)]
    sym_sh = next(s for s in shs if s[1] == 2)
    str_sh = shs[sym_sh[6]]
    shndx_arr = None
    for s in shs:
        if s[1] == 18:
            shndx_arr = struct.unpack_from(f'<{s[5] // 4}I', obj, s[4])
            break
    rela_by_sec = {s[7]: s for s in shs if s[1] == 4}
    sec_syms = {}
    for idx in range(sym_sh[5] // 24):
        st_name, st_info, _, st_shndx, st_value, st_size = struct.unpack_from('<IBBHQQ', obj, sym_sh[4] + idx * 24)
        if st_size == 0 or (st_info & 0xf) != 2:
            continue
        sec_i = shndx_arr[idx] if st_shndx == 0xffff and shndx_arr is not None else st_shndx
        if sec_i == 0 or sec_i >= e_shnum or st_value != 0 or st_size != shs[sec_i][5]:
            continue
        off = str_sh[4] + st_name
        sec_syms.setdefault(sec_i, []).append(obj[off:obj.index(b'\x00', off)].decode('utf-8', 'replace'))
    for sec_i, names in sec_syms.items():
        sh = shs[sec_i]
        if (sh[2] & 0x4) == 0:
            continue
        rels = []
        rsh = rela_by_sec.get(sec_i)
        if rsh is not None:
            for pos in range(rsh[4], rsh[4] + rsh[5], 24):
                r_off, r_info, r_add = struct.unpack_from('<QQq', obj, pos)
                rels.append((r_off, r_info & 0xffffffff, r_add))
        yield names, obj[sh[4]:sh[4] + sh[5]], rels


def load_target():
    data = (ROOT / TARGET).read_bytes()
    if sha(data) != TARGET_SHA256:
        raise SystemExit('Target binary SHA-256 mismatch')
    secs = sections(data)
    text = next(s for s in secs if s['name'] == '.text')
    rodata = next(s for s in secs if s['name'] == '.rodata')
    drr = next(s for s in secs if s['name'] == '.data.rel.ro')
    reladyn = next(s for s in secs if s['name'] == '.rela.dyn')
    ro_va, ro_off, ro_end = rodata['address'], rodata['offset'], rodata['address'] + rodata['size']
    dr_va, dr_off, dr_end = drr['address'], drr['offset'], drr['address'] + drr['size']
    loc_by_va = {}
    for pos in range(reladyn['offset'], reladyn['offset'] + reladyn['size'], 24):
        r_off, r_info, r_add = struct.unpack_from('<QQq', data, pos)
        if (r_info & 0xffffffff) != 8 or not (dr_va <= r_off <= dr_end - 24 and ro_va <= r_add < ro_end):
            continue
        flen, line, col = struct.unpack_from('<QII', data, dr_off + (r_off - dr_va) + 8)
        if 6 <= flen <= 220 and 1 <= line <= 50000 and 1 <= col <= 500 and r_add + flen <= ro_end:
            raw = data[ro_off + (r_add - ro_va):ro_off + (r_add - ro_va) + flen]
            if raw.endswith(b'.rs') and all(32 <= b < 127 for b in raw):
                loc_by_va[r_off] = f"{raw.decode('ascii')}:{line}"
    _, fdes, _ = fde_extents(data)
    fde_by_start = {f['start']: f['end'] for f in fdes if f['section'] == '.text'}
    return data, text, loc_by_va, fde_by_start


def is_first_party_location(loc: str) -> bool:
    return '/home/ubuntu/hl/' in loc and 'z_vendor/' not in loc


_VERSIONED_VENDOR = re.compile(r'z_vendor/([A-Za-z0-9_-]+?)-(\d+\.\d+\.\d+[^/]*)/')


def version_conflict(crate: str, version: str, locs) -> bool:
    """True if a referenced node Location names a different vendored version of the same crate
    (e.g. a body compiled from hashbrown 0.15.2 matched at a site whose Locations are
    z_vendor/hashbrown-0.16.1/): the crate_version label would be contradicted by the target."""
    for loc in locs:
        for name, ver in _VERSIONED_VENDOR.findall(loc):
            if name.replace('-', '_') == crate.replace('-', '_') and ver != version:
                return True
    return False


def location_proof(data, text, loc_by_va, start, relocations):
    """Locations referenced by PC32 fields; None if any is first-party (window rejected)."""
    t_va, t_off = text['address'], text['offset']
    locs = []
    for r in relocations:
        if r['kind'] == 2:
            disp = struct.unpack_from('<i', data, t_off + (start - t_va) + r['offset'])[0]
            loc = loc_by_va.get(start + r['offset'] + disp - r['addend'])
            if loc is not None:
                if is_first_party_location(loc):
                    return None
                locs.append(loc)
    return sorted(set(locs))


def occupied_intervals():
    """Registered research/byte-windows.json windows (excluding this packet's own ids)."""
    bw = json.loads((ROOT / 'research/byte-windows.json').read_text(encoding="utf-8"))
    iv = sorted((w['start'], w['end']) for w in bw['windows']
                if w.get('target') == 'node115' and not w['id'].startswith(WINDOW_PREFIX))
    merged = []
    for s, e in iv:
        if merged and s < merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], e))
        else:
            merged.append((s, e))
    return merged


def overlaps_any(merged, s, e):
    i = bisect.bisect_right(merged, (s, float('inf')))
    return (i > 0 and merged[i - 1][1] > s) or (i < len(merged) and merged[i][0] < e)


def mask_of(rels, n):
    return {k for r in rels for k in range(r['offset'], min(r['offset'] + r['width'], n))}


def gate_ok(body, rels):
    m = mask_of(rels, len(body))
    return len(body) >= MIN_BYTES and len(body) - len(m) >= MIN_UNMASKED_BYTES and len(m) * 2 <= len(body)


def parse_templates(deps_dir: Path):
    """Dependency-owned function bodies from the harness objects.

    A body (bytes + relocation kinds/addends) emitted under symbols of more than one owner
    (e.g. identical glue for an indexmap type and an alloc/std/harness type) is ambiguous and
    dropped, so a window is never credited to a crate whose code is not distinguishable."""
    objs = sorted(deps_dir.glob('*hl_w20_vd_bin*.rcgu.o'))
    if not objs:
        raise SystemExit(f'No hl_w20_vd_bin .rcgu.o objects in {deps_dir}')
    templates, owners = {}, {}
    for p in objs:
        for names, body, rels in object_functions(p.read_bytes()):
            rd = sorted(({'offset': o, 'width': 4, 'kind': t, 'addend': a} for o, t, a in rels),
                        key=lambda r: (r['offset'], r['kind'], r['addend']))
            key = (body, tuple((r['offset'], r['kind'], r['addend']) for r in rd))
            own = owners.setdefault(key, set())
            for n in names:
                o = symbol_owner(n)
                own.add('harness' if o is None or o.startswith(HARNESS_PREFIX) else o)
            sym = next((n for n in names if classify_symbol(n) is not None), None)
            if sym is None or any(t not in SUPPORTED_RELOCS for _, t, _ in rels) or not gate_ok(body, rd):
                continue
            prev = templates.get(key)
            cand = re.sub(r'\.llvm\.\d+$', '', sym)
            if prev is None or (len(cand), cand) < (len(prev['symbol']), prev['symbol']):
                crate, ver, lic = classify_symbol(sym)
                templates[key] = {'symbol': cand, 'crate': crate, 'crate_version': ver, 'license': lic,
                                  'body': body, 'relocations': rd}
    out = {}
    for key, tpl in templates.items():
        if len(owners[key]) == 1:
            out[key] = tpl
    return out


def generate(deps_dir: Path):
    data, text, loc_by_va, fde_by_start = load_target()
    t_va, t_off = text['address'], text['offset']
    occ = occupied_intervals()
    templates = parse_templates(deps_dir)
    by_len = {}
    for s, e in fde_by_start.items():
        if e - s >= MIN_BYTES and not overlaps_any(occ, s, e):
            by_len.setdefault(e - s, []).append(s)
    matched, rejected_loc = {}, 0
    # Deterministic template order: smallest symbol first so labels are stable across rebuilds.
    for tpl in sorted(templates.values(), key=lambda t: (len(t['body']), t['symbol'])):
        body, rels = tpl['body'], tpl['relocations']
        m = mask_of(rels, len(body))
        probe = [i for i in range(0, len(body), 7) if i not in m][:24]
        for s in by_len.get(len(body), ()):
            if s in matched:
                continue
            tgt = data[t_off + s - t_va:t_off + s - t_va + len(body)]
            if any(tgt[i] != body[i] for i in probe):
                continue
            res = compare(body, tgt, rels)
            if not res['relocation_qualified']:
                continue
            locs = location_proof(data, text, loc_by_va, s, rels)
            if locs is None:
                rejected_loc += 1
                continue
            if drop_glue_needs_location(tpl['symbol']) and not any(
                    f"z_vendor/{tpl['crate']}" in l for l in locs):
                continue
            if version_conflict(tpl['crate'], tpl['crate_version'], locs):
                continue
            matched[s] = (s, fde_by_start[s], tpl, res, locs, sha(tgt))
    rows = sorted(matched.values(), key=lambda r: r[0])
    bodies, index = bytearray(), {}
    windows, records = [], []
    by_crate = Counter()
    by_crate_b = Counter()
    raw_b = loc_w = 0
    for i, (s, e, tpl, res, locs, tsha) in enumerate(rows):
        body = tpl['body']
        bsha = sha(body)
        if bsha not in index:
            index[bsha] = len(bodies)
            bodies.extend(body)
        boff = index[bsha]
        wid = f'{WINDOW_PREFIX}{s:x}'
        by_crate[tpl['crate']] += 1
        by_crate_b[tpl['crate']] += e - s
        raw_b += res['raw_equal_bytes']
        loc_w += bool(locs)
        windows.append({
            'id': wid,
            'label': f"{tpl['crate']} ({tpl['crate_version']}) {tpl['symbol']}",
            'component': 'foundation',
            'dependency': 'vendored-crates',
            'target': 'node115',
            'start': s,
            'end': e,
            'target_body_sha256': tsha,
            'source': {'path': f'{REL}/bodies.bin', 'encoding': 'binary', 'offset': boff, 'body_sha256': bsha},
            'source_kind': 'published-crate rebuild',
            'boundary_basis': BOUNDARY_BASIS,
            'evidence': f'{REL}/windows.json',
            'relocations': {'path': f'{REL}/windows.json', 'pointer': ['records', i, 'relocations']},
        })
        records.append({
            'id': wid, 'start': s, 'end': e, 'source_offset': boff, 'source_body_sha256': bsha,
            'dependency_identity': f"vendored-crates:{tpl['crate']}", 'crate': tpl['crate'],
            'crate_version': tpl['crate_version'], 'license': tpl['license'], 'source_symbol': tpl['symbol'],
            'bytes': e - s, 'raw_equal_bytes': res['raw_equal_bytes'],
            'relocation_bytes': res['relocation_bytes'], 'non_relocation_difference_offsets': [],
            'relocations': tpl['relocations'], 'locations': locs,
        })
    (HERE / 'bodies.bin').write_bytes(bytes(bodies))
    total = sum(e - s for s, e, *_ in rows)
    doc = {
        'schema_version': 1,
        'work_item': HERE.name,
        'target': {'path': TARGET, 'sha256': TARGET_SHA256, 'registry_name': 'node115'},
        'toolchain': 'rustc 1.95.0 (59807616e 2026-04-14)',
        'profile': 'opt-level=3, overflow-checks=true, lto="thin", workspace rlib+bin, tikv-jemallocator=0.6.0',
        'window_prefix': WINDOW_PREFIX,
        'summary': {
            'window_count': len(windows), 'total_bytes': total, 'raw_equal_bytes': raw_b,
            'unique_bodies': len(index), 'bodies_bin_bytes': len(bodies), 'bodies_bin_sha256': sha(bytes(bodies)),
            'direct_location_proven_windows': loc_w, 'rejected_first_party_location': rejected_loc,
            'first_party_windows': 0,
            'by_crate': {k: {'windows': by_crate[k], 'bytes': by_crate_b[k]} for k in sorted(by_crate)},
        },
        'windows': windows,
        'records': records,
    }
    (HERE / 'windows.json').write_text(json.dumps(doc, separators=(',', ':')) + '\n', encoding="utf-8")
    print(f'GENERATED {len(windows)} windows / {total:,} B (raw-equal {raw_b:,} B), '
          f'{len(index)} unique bodies ({len(bodies):,} B), rejected_fp_loc={rejected_loc}')
    print('by_crate', dict(by_crate), dict(by_crate_b))


def rebuild_harness(target_dir: Path) -> Path:
    env = dict(os.environ, RUSTFLAGS='-C save-temps', CARGO_TARGET_DIR=str(target_dir))
    env.setdefault('CARGO_BUILD_JOBS', '2')
    subprocess.run(['cargo', '+1.95.0', 'build', '--manifest-path', str(HARNESS_DIR / 'Cargo.toml'),
                    '--release', '--target', 'x86_64-unknown-linux-gnu', '--offline', '--locked'],
                   env=env, check=True)
    return target_dir / 'x86_64-unknown-linux-gnu/release/deps'


def verify(rebuild=False, windows_doc=None, bodies=None):
    data, text, loc_by_va, fde_by_start = load_target()
    t_va, t_off = text['address'], text['offset']
    occ = occupied_intervals()
    doc = windows_doc if windows_doc is not None else json.loads((HERE / 'windows.json').read_text(encoding="utf-8"))
    bodies = bodies if bodies is not None else (HERE / 'bodies.bin').read_bytes()
    summ = doc['summary']
    if sha(bodies) != summ['bodies_bin_sha256'] or len(bodies) != summ['bodies_bin_bytes']:
        raise SystemExit('bodies.bin SHA-256/size mismatch')
    if doc['target']['sha256'] != TARGET_SHA256:
        raise SystemExit('windows.json bound to another target')
    rebuilt = None
    if rebuild:
        # Fresh, isolated cargo target dir (wiped first) so no cached object can satisfy the check.
        td = Path(rebuild if isinstance(rebuild, (str, Path)) else ROOT / 'work/target/w20-vendored-deps/rebuild-verify')
        if td.exists():
            shutil.rmtree(td)
        rebuilt = {sha(t['body']) for t in parse_templates(rebuild_harness(td)).values()}
    ws, recs = doc['windows'], doc['records']
    if len(ws) != summ['window_count'] or len(recs) != len(ws):
        raise SystemExit('window_count mismatch')
    keys = {'id', 'label', 'component', 'dependency', 'target', 'start', 'end', 'target_body_sha256', 'source',
            'source_kind', 'boundary_basis', 'evidence', 'relocations'}
    prev_end, tot, raw = -1, 0, 0
    seen = set()
    for i, (w, r) in enumerate(zip(ws, recs)):
        wid = w['id']
        if set(w) != keys or not wid.startswith(WINDOW_PREFIX) or wid in seen or r['id'] != wid:
            raise SystemExit(f'Malformed/duplicate window entry: {wid}')
        seen.add(wid)
        if w['dependency'] != 'vendored-crates' or w['component'] != 'foundation' or w['target'] != 'node115':
            raise SystemExit(f'Attribution must be dependency-only: {wid}')
        cls = classify_symbol(r['source_symbol'])
        if cls is None or cls[0] != r['crate'] or cls[1] != r['crate_version']:
            raise SystemExit(f'Symbol/crate attribution mismatch: {wid}')
        if w['relocations'] != {'path': f'{REL}/windows.json', 'pointer': ['records', i, 'relocations']}:
            raise SystemExit(f'Relocation pointer mismatch: {wid}')
        s, e = w['start'], w['end']
        if type(s) is not int or type(e) is not int or s < prev_end or (r['start'], r['end']) != (s, e):
            raise SystemExit(f'Unsorted/overlapping/inconsistent window {wid}')
        prev_end = e
        if fde_by_start.get(s) != e:
            raise SystemExit(f'{wid} is not a complete .eh_frame .text FDE')
        if overlaps_any(occ, s, e):
            raise SystemExit(f'{wid} overlaps research/byte-windows.json')
        src = w['source']
        if src['path'] != f'{REL}/bodies.bin' or src['offset'] != r['source_offset'] \
                or src['body_sha256'] != r['source_body_sha256']:
            raise SystemExit(f'Source reference mismatch: {wid}')
        body = bodies[src['offset']:src['offset'] + (e - s)]
        if len(body) != e - s or sha(body) != src['body_sha256']:
            raise SystemExit(f'Body hash/length mismatch: {wid}')
        if rebuilt is not None and src['body_sha256'] not in rebuilt:
            raise SystemExit(f'Rebuilt harness did not reproduce {wid}')
        rels = r['relocations']
        if any(x['kind'] not in SUPPORTED_RELOCS or x['width'] != 4 for x in rels) or not gate_ok(body, rels):
            raise SystemExit(f'Relocation/mask gate failed: {wid}')
        tgt = data[t_off + s - t_va:t_off + e - t_va]
        if sha(tgt) != w['target_body_sha256']:
            raise SystemExit(f'target_body_sha256 mismatch: {wid}')
        res = compare(body, tgt, rels)
        if not res['relocation_qualified'] or res['raw_equal_bytes'] != r['raw_equal_bytes']:
            raise SystemExit(f'byte_progress.compare failed: {wid}')
        locs = location_proof(data, text, loc_by_va, s, rels)
        if locs is None or locs != r['locations']:
            raise SystemExit(f'Location gate failed: {wid}')
        if drop_glue_needs_location(r['source_symbol']) and not any(f"z_vendor/{r['crate']}" in l for l in locs):
            raise SystemExit(f'Layout-generic drop glue credited without crate Location: {wid}')
        if version_conflict(r['crate'], r['crate_version'], locs):
            raise SystemExit(f'Node Location contradicts crate_version label: {wid}')
        tot += e - s
        raw += res['raw_equal_bytes']
    if tot != summ['total_bytes'] or raw != summ['raw_equal_bytes']:
        raise SystemExit('Aggregate totals mismatch')
    print(f'PASS: {len(ws)}/{len(ws)} windows relocation-qualified, {tot:,} B '
          f'({raw:,} raw-equal), 0 non-relocation diffs, 0 overlaps, rebuild={rebuild}')
    return len(ws), tot, raw


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--generate', type=Path)
    ap.add_argument('--verify', action='store_true')
    ap.add_argument('--rebuild', action='store_true', help='rebuild the harness offline into a fresh target dir')
    a = ap.parse_args()
    if a.generate:
        generate(a.generate)
    else:
        verify(rebuild=a.rebuild)


if __name__ == '__main__':
    main()
