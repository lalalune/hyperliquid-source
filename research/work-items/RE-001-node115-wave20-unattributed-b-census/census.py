#!/usr/bin/env python3
"""RE-001 Wave-20 unattributed-b census: match & verify rustc 1.95.0 sysroot generic
instantiations (drop glue, driftsort_main, fmt/Drop impls) against node #115.

Generation (needs the harness built with `-C save-temps` for both profiles):
    python3 census.py --generate --deps release=<deps dir> --deps o2=<deps dir> --bucket <bucket.json>
Verification (offline, needs only the target, bodies.bin and windows.json):
    python3 census.py --verify [--rebuild]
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
import tempfile
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent


def find_repo_root(start: Path) -> Path:
    for p in (start, *start.parents):
        if (p / 'artifacts/node/115/hl-node').is_file() and (p / 'tools/byte_progress.py').is_file():
            return p
    raise SystemExit('Could not locate hyperliquid-source repository root')


ROOT = find_repo_root(HERE)
REL_HERE = HERE.relative_to(ROOT).as_posix()
TARGET = 'artifacts/node/115/hl-node'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
WINDOW_PREFIX = 'node115-w20-unattributed-b-'
BAND_START = 0x3400000
MIN_BYTES = 64
MIN_UNMASKED_BYTES = 48
PROFILES = ('release', 'o2')
HARNESS_CRATES = ('hl_w20_unb_lib', 'hl_w20_unb_probe', 'hl_w20_unb_coll1', 'hl_w20_unb_coll', 'hl_w20_unb_bin')
TOOLCHAIN = 'rustc 1.95.0 (59807616e 2026-04-14)'

sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402
from byte_progress import compare  # noqa: E402

# Sysroot crate -> registry dependency tag.
SYSROOT = {
    'core': 'rust-core',
    'alloc': 'rust-alloc',
    'std': 'rust-std',
    'panic_unwind': 'rust-std',
    'addr2line': 'rust-std',
    'gimli': 'rust-std',
    'rustc_demangle': 'rust-std',
    'object': 'rust-std',
    'miniz_oxide': 'rust-std',
    'hashbrown': 'rust-std',
    'std_detect': 'rust-std',
}


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def owner_crate(sym: str):
    """Crate that owns the code of a compiled symbol (legacy or v0 mangling)."""
    sym = re.sub(r'\.llvm\.\d+$', '', sym)
    if sym.startswith('_R'):
        m = re.search(r'C[sh]?[0-9A-Za-z]*_(\d+)([A-Za-z_][A-Za-z0-9_]*)', sym)
        if not m:
            return None
        n = int(m.group(1))
        return m.group(2)[:n]
    m = re.match(r'^_ZN(\d+)(.*)', sym)
    if not m:
        return None
    n = int(m.group(1))
    first = m.group(2)[:n]
    if first.startswith('_$LT$'):
        inner = first[5:]
        if inner.startswith(('$RF$', '$BP$', '$u5b$', '$LP$')):
            # `impl Trait for &T` / `*T` / `[T]` / tuples live in the trait's crate.
            t = re.search(r'\$u20\$as\$u20\$([a-z_]+)\.\.', first)
            return t.group(1) if t else 'core'
        return inner.split('..', 1)[0]
    return first


def classify_symbol(sym: str):
    """Return (dependency, crate, note) for accepted sysroot instantiations, else None.

    Harness-authored functions (`hl_w20_unb_*::...` that are not compiler drop glue or
    sysroot generics) are rejected: the harness only supplies type layouts.
    """
    base = re.sub(r'\.llvm\.\d+$', '', sym)
    crate = owner_crate(base)
    if crate in HARNESS_CRATES or crate is None:
        return None
    dep = SYSROOT.get(crate)
    if dep is None:
        return None
    is_drop_glue = 'drop_in_place' in base
    if is_drop_glue:
        dep, crate = 'rust-core', 'core'
    std_internal = base.startswith('_R') and not any(h in base for h in HARNESS_CRATES)
    note = ('std-internal instantiation' if std_internal
            else 'layout-equivalent type parameters; original node types unknown')
    return dep, crate, note


def object_functions_xindex(obj: bytes):
    if obj[:4] != b'\x7fELF':
        return
    e_shoff = struct.unpack_from('<Q', obj, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from('<HHH', obj, 58)
    sh0 = struct.unpack_from('<IIQQQQIIQQ', obj, e_shoff)
    if e_shnum == 0:
        e_shnum = sh0[5]
    shs = [struct.unpack_from('<IIQQQQIIQQ', obj, e_shoff + i * e_shentsize) for i in range(e_shnum)]
    symtab_idx = next(i for i, s in enumerate(shs) if s[1] == 2)
    sym_sh = shs[symtab_idx]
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
        if sec_i == 0 or sec_i >= e_shnum:
            continue
        if st_value != 0 or st_size != shs[sec_i][5]:
            continue
        off = str_sh[4] + st_name
        sec_syms.setdefault(sec_i, []).append(obj[off:obj.index(b'\x00', off)].decode('utf-8', 'replace'))
    for sec_i, names in sec_syms.items():
        sh = shs[sec_i]
        if (sh[2] & 0x4) == 0:
            continue
        body = obj[sh[4]:sh[4] + sh[5]]
        rels = []
        rsh = rela_by_sec.get(sec_i)
        if rsh is not None:
            for pos in range(rsh[4], rsh[4] + rsh[5], 24):
                r_off, r_info, r_add = struct.unpack_from('<QQq', obj, pos)
                rels.append((r_off, r_info & 0xffffffff, r_add))
        yield names, body, rels


def load_node115_elf(data: bytes):
    secs = sections(data)
    text = next(s for s in secs if s['name'] == '.text')
    rodata = next(s for s in secs if s['name'] == '.rodata')
    datarelro = next(s for s in secs if s['name'] == '.data.rel.ro')
    reladyn = next(s for s in secs if s['name'] == '.rela.dyn')
    ro_va, ro_off, ro_end = rodata['address'], rodata['offset'], rodata['address'] + rodata['size']
    dr_va, dr_off, dr_end = datarelro['address'], datarelro['offset'], datarelro['address'] + datarelro['size']
    loc_by_va = {}
    for pos in range(reladyn['offset'], reladyn['offset'] + reladyn['size'], 24):
        r_off, r_info, r_add = struct.unpack_from('<QQq', data, pos)
        if (r_info & 0xffffffff) != 8:
            continue
        if dr_va <= r_off <= dr_end - 24 and ro_va <= r_add < ro_end:
            flen, line, col = struct.unpack_from('<QII', data, dr_off + (r_off - dr_va) + 8)
            if 6 <= flen <= 220 and 1 <= line <= 50000 and 1 <= col <= 500 and r_add + flen <= ro_end:
                raw = data[ro_off + (r_add - ro_va):ro_off + (r_add - ro_va) + flen]
                if raw.endswith(b'.rs') and all(32 <= b < 127 for b in raw):
                    loc_by_va[r_off] = f"{raw.decode('ascii')}:{line}"
    _, fdes, _ = fde_extents(data)
    fde_by_start = {f['start']: f['end'] for f in fdes if f['section'] == '.text'}
    return text, loc_by_va, fde_by_start


def check_location_proof(data: bytes, text: dict, loc_by_va: dict, start: int, relocations: list):
    """Sorted sysroot Location paths reached by PC32 relocations; None on first-party leakage."""
    t_va, t_off = text['address'], text['offset']
    locs = []
    for r in relocations:
        if r['kind'] == 2:
            disp = struct.unpack_from('<i', data, t_off + (start - t_va) + r['offset'])[0]
            loc = loc_by_va.get(start + r['offset'] + disp - r['addend'])
            if loc is not None:
                if '/home/ubuntu/hl/' in loc and 'z_vendor/' not in loc:
                    return None
                locs.append(loc)
    return sorted(set(locs))


def load_registry_intervals():
    bw = json.loads((ROOT / 'research/byte-windows.json').read_text())
    iv = sorted((w['start'], w['end']) for w in bw['windows']
                if w.get('target') == 'node115' and not w.get('id', '').startswith(WINDOW_PREFIX))
    return iv


def overlaps_any(iv, s: int, e: int) -> bool:
    idx = bisect.bisect_right(iv, (s, float('inf')))
    if idx > 0 and iv[idx - 1][1] > s:
        return True
    return idx < len(iv) and iv[idx][0] < e


def mask_ok(body_len: int, rels: list) -> bool:
    if any(r['offset'] < 0 or r['width'] <= 0 for r in rels):
        raise ValueError("relocation offset/width must be positive")
    masked = {k for r in rels for k in range(r['offset'], min(r['offset'] + r['width'], body_len))}
    return body_len >= MIN_BYTES and body_len - len(masked) >= MIN_UNMASKED_BYTES and len(masked) * 2 <= body_len


def parse_templates(deps: dict):
    """deps: {profile: Path}. Returns {key: template} preferring the first profile listed."""
    templates = {}
    for profile, ddir in deps.items():
        objs = sorted(Path(ddir).glob('*hl_w20_unb_bin*.rcgu.o'))
        if not objs:
            raise SystemExit(f'No hl_w20_unb_bin .rcgu.o files in {ddir}')
        for obj_p in objs:
            for names, body, rels in object_functions_xindex(obj_p.read_bytes()):
                sym = next((n for n in names if classify_symbol(n) is not None), None)
                if not sym or len(body) < MIN_BYTES:
                    continue
                rel_dicts = []
                ok = True
                for r_off, r_typ, r_add in rels:
                    if r_typ not in (2, 4, 9, 41, 42):
                        ok = False
                        break
                    rel_dicts.append({'offset': r_off, 'width': 4, 'kind': r_typ, 'addend': r_add})
                if not ok or not mask_ok(len(body), rel_dicts):
                    continue
                rel_dicts.sort(key=lambda r: (r['offset'], r['kind'], r['addend']))
                key = (sha(body), tuple((r['offset'], r['kind'], r['addend']) for r in rel_dicts))
                if key in templates:
                    if profile not in templates[key]['profiles']:
                        templates[key]['profiles'].append(profile)
                    continue
                dep, crate, note = classify_symbol(sym)
                templates[key] = {
                    'symbol': re.sub(r'\.llvm\.\d+$', '', sym), 'dependency': dep, 'crate': crate,
                    'note': note, 'body': body, 'relocations': rel_dicts, 'profiles': [profile],
                }
    return templates


def family_of(symbol: str) -> str:
    for pat, fam in ((r'drop_in_place', 'core::ptr::drop_in_place glue'),
                     (r'driftsort_main', 'core::slice::sort::stable::driftsort_main'),
                     (r'core..mem..drop|4core3mem4drop', 'core::mem::drop'),
                     (r'fmt', 'core::fmt impls'),
                     (r'vec_deque', 'alloc::collections::vec_deque'),
                     (r'Vec\$LT\$T\$C\$A\$GT\$\$u20\$as\$u20\$core..ops..drop', 'alloc::vec::Vec Drop'),
                     (r'SlicePartialEq', 'core::slice::cmp')):
        if re.search(pat, symbol):
            return fam
    return 'other sysroot'


def generate(deps: dict, bucket: Path):
    data = (ROOT / TARGET).read_bytes()
    if sha(data) != TARGET_SHA256:
        raise SystemExit('Target binary SHA-256 mismatch')
    text, loc_by_va, fde_by_start = load_node115_elf(data)
    t_va, t_off = text['address'], text['offset']
    occupied = load_registry_intervals()
    bucket_fdes = json.loads(bucket.read_text())['fdes']
    cands_by_len = {}
    for f in bucket_fdes:
        s, e = int(f['start'], 16), int(f['end'], 16)
        if s < BAND_START or fde_by_start.get(s) != e or e - s < MIN_BYTES or overlaps_any(occupied, s, e):
            continue
        cands_by_len.setdefault(e - s, []).append((s, e))
    templates = parse_templates(deps)
    matched = {}
    rejected_loc = 0
    # Deterministic order: release-profile templates first, then by symbol.
    order = sorted(templates.values(), key=lambda t: (PROFILES.index(t['profiles'][0]), t['symbol'], sha(t['body'])))
    for tpl in order:
        body = tpl['body']
        for s, e in cands_by_len.get(len(body), ()):
            if s in matched:
                continue
            tgt = data[t_off + (s - t_va):t_off + (e - t_va)]
            res = compare(body, tgt, tpl['relocations'])
            if not res['relocation_qualified']:
                continue
            locs = check_location_proof(data, text, loc_by_va, s, tpl['relocations'])
            if locs is None:
                rejected_loc += 1
                continue
            matched[s] = (s, e, tpl, res, locs, sha(tgt))
    rows = sorted(matched.values(), key=lambda x: x[0])
    bodies = bytearray()
    body_index = {}
    windows, records = [], []
    by_dep, by_fam, by_prof = Counter(), Counter(), Counter()
    by_dep_b, by_fam_b, by_prof_b = Counter(), Counter(), Counter()
    evidence = f'{REL_HERE}/windows.json'
    for i, (s, e, tpl, res, locs, tsha) in enumerate(rows):
        body = tpl['body']
        bsha = sha(body)
        if bsha not in body_index:
            body_index[bsha] = len(bodies)
            bodies.extend(body)
        boff = body_index[bsha]
        fam = family_of(tpl['symbol'])
        prof = tpl['profiles'][0]
        n = e - s
        by_dep[tpl['dependency']] += 1
        by_dep_b[tpl['dependency']] += n
        by_fam[fam] += 1
        by_fam_b[fam] += n
        by_prof[prof] += 1
        by_prof_b[prof] += n
        windows.append({
            'id': f'{WINDOW_PREFIX}{s:x}',
            'label': f"{tpl['crate']} (rustc-1.95.0-sysroot) {tpl['symbol'][:160]} [{tpl['note']}; profile {prof}]",
            'component': 'foundation',
            'dependency': tpl['dependency'],
            'target': 'node115',
            'start': s,
            'end': e,
            'target_body_sha256': tsha,
            'source': {'path': f'{REL_HERE}/bodies.bin', 'encoding': 'binary', 'offset': boff, 'body_sha256': bsha},
            'source_kind': 'sysroot-crate rebuild',
            'boundary_basis': ('Complete .eh_frame .text FDE matched to an unmodified rustc 1.95.0 sysroot generic '
                               'instantiation compiled in the Wave-20 unattributed-b workspace ThinLTO harness '
                               f'(profile {prof}) with PIE .data.rel.ro Location gate'),
            'evidence': evidence,
            'relocations': {'path': evidence, 'pointer': ['records', i, 'relocations']},
        })
        records.append({
            'start': s, 'end': e, 'source_offset': boff, 'source_body_sha256': bsha,
            'source_symbol': tpl['symbol'], 'crate': tpl['crate'], 'family': fam, 'profiles': tpl['profiles'],
            'raw_equal_bytes': res['raw_equal_bytes'], 'locations': locs, 'relocations': tpl['relocations'],
        })
    (HERE / 'bodies.bin').write_bytes(bytes(bodies))
    total = sum(r['end'] - r['start'] for r in records)
    raw = sum(r['raw_equal_bytes'] for r in records)
    doc = {
        'schema_version': 1,
        'work_item': 'RE-001',
        'target': TARGET,
        'target_sha256': TARGET_SHA256,
        'toolchain': TOOLCHAIN,
        'profiles': {'release': 'opt-level=3, overflow-checks=true, lto="thin"',
                     'o2': 'inherits release, opt-level=2'},
        'window_prefix': WINDOW_PREFIX,
        'band_start': BAND_START,
        'gates': {'min_bytes': MIN_BYTES, 'min_unmasked_bytes': MIN_UNMASKED_BYTES, 'max_mask_fraction': 0.5},
        'window_count': len(windows),
        'total_bytes': total,
        'raw_equal_bytes': raw,
        'unique_templates': len(body_index),
        'bodies_bin_bytes': len(bodies),
        'bodies_bin_sha256': sha(bytes(bodies)),
        'direct_location_proven_windows': sum(1 for r in records if r['locations']),
        'rejected_first_party_location': rejected_loc,
        'by_dependency': {k: {'windows': by_dep[k], 'bytes': by_dep_b[k]} for k in sorted(by_dep)},
        'by_family': {k: {'windows': by_fam[k], 'bytes': by_fam_b[k]} for k in sorted(by_fam)},
        'by_profile': {k: {'windows': by_prof[k], 'bytes': by_prof_b[k]} for k in sorted(by_prof)},
        'windows': windows,
        'records': records,
    }
    (HERE / 'windows.json').write_text(json.dumps(doc, indent=1) + '\n')
    print(f'GENERATED: {len(windows):,} windows / {total:,} B ({raw:,} raw-equal), '
          f'{len(body_index)} unique bodies ({len(bodies):,} B), rejected_fp_loc={rejected_loc}')
    print('by_family:', doc['by_family'])
    print('by_profile:', doc['by_profile'])


def rebuild_harness(target_dir: Path) -> dict:
    env = dict(os.environ)
    env['RUSTFLAGS'] = '-C save-temps'
    env['CARGO_TARGET_DIR'] = str(target_dir)
    env['CARGO_BUILD_JOBS'] = env.get('CARGO_BUILD_JOBS', '2')
    out = {}
    for prof in PROFILES:
        subprocess.run(['cargo', '+1.95.0', 'build', '--manifest-path', str(HERE / 'harness/Cargo.toml'),
                        '--profile', prof, '--target', 'x86_64-unknown-linux-gnu', '--offline', '--locked'],
                       env=env, check=True)
        out[prof] = target_dir / 'x86_64-unknown-linux-gnu' / prof / 'deps'
    return out


def verify(rebuild: bool = False, bodies_override: bytes = None):
    data = (ROOT / TARGET).read_bytes()
    if sha(data) != TARGET_SHA256:
        raise SystemExit('Target binary SHA-256 mismatch')
    text, loc_by_va, fde_by_start = load_node115_elf(data)
    t_va, t_off = text['address'], text['offset']
    occupied = load_registry_intervals()
    doc = json.loads((HERE / 'windows.json').read_text())
    bodies = bodies_override if bodies_override is not None else (HERE / 'bodies.bin').read_bytes()
    if bodies_override is None and (sha(bodies) != doc['bodies_bin_sha256'] or len(bodies) != doc['bodies_bin_bytes']):
        raise SystemExit('bodies.bin SHA-256/size mismatch')
    rebuilt = None
    if rebuild:
        with tempfile.TemporaryDirectory(prefix='hl-w20-unb-') as td:
            tpls = parse_templates(rebuild_harness(Path(td)))
            rebuilt = {k[0] for k in tpls}
    windows, records = doc['windows'], doc['records']
    if len(windows) != doc['window_count'] or len(records) != len(windows):
        raise SystemExit('window/record count mismatch')
    prev_end, tot, raw, seen = -1, 0, 0, set()
    for i, (w, r) in enumerate(zip(windows, records)):
        wid = w['id']
        if not wid.startswith(WINDOW_PREFIX) or wid in seen or wid != f'{WINDOW_PREFIX}{w["start"]:x}':
            raise SystemExit(f'Invalid or duplicate window id: {wid}')
        seen.add(wid)
        s, e = w['start'], w['end']
        if (r['start'], r['end']) != (s, e) or w['relocations']['pointer'] != ['records', i, 'relocations']:
            raise SystemExit(f'Record pointer mismatch on {wid}')
        cls = classify_symbol(r['source_symbol'])
        if cls is None or w['dependency'] != cls[0] or r['crate'] != cls[1] or w['component'] != 'foundation':
            raise SystemExit(f'Bad attribution on {wid}: {r["source_symbol"]}')
        if s < prev_end or s < BAND_START:
            raise SystemExit(f'Unsorted/overlapping/out-of-band window at {s:#x}')
        prev_end = e
        if fde_by_start.get(s) != e:
            raise SystemExit(f'Window {wid} is not a complete .eh_frame FDE')
        if overlaps_any(occupied, s, e):
            raise SystemExit(f'Window {wid} overlaps research/byte-windows.json')
        src = w['source']
        body = bodies[src['offset']:src['offset'] + (e - s)]
        if len(body) != e - s or sha(body) != src['body_sha256'] or r['source_body_sha256'] != src['body_sha256']:
            raise SystemExit(f'Body hash/len mismatch on {wid}')
        if rebuilt is not None and src['body_sha256'] not in rebuilt:
            raise SystemExit(f'Rebuilt harness did not reproduce body for {wid}')
        rels = r['relocations']
        if not mask_ok(len(body), rels):
            raise SystemExit(f'Mask/length gate failed on {wid}')
        tgt = data[t_off + (s - t_va):t_off + (e - t_va)]
        if sha(tgt) != w['target_body_sha256']:
            raise SystemExit(f'target_body_sha256 mismatch on {wid}')
        res = compare(body, tgt, rels)
        if not res['relocation_qualified'] or res['raw_equal_bytes'] != r['raw_equal_bytes']:
            raise SystemExit(f'byte_progress.compare failed on {wid}')
        locs = check_location_proof(data, text, loc_by_va, s, rels)
        if locs is None or locs != r['locations']:
            raise SystemExit(f'Location ELF gate failed on {wid}')
        tot += e - s
        raw += res['raw_equal_bytes']
    if tot != doc['total_bytes'] or raw != doc['raw_equal_bytes']:
        raise SystemExit('Aggregate byte totals mismatch')
    print(f'PASS: {len(windows):,}/{len(windows):,} complete-FDE windows relocation-qualified, '
          f'{tot:,} B ({raw:,}/{tot:,} = {100 * raw / max(tot, 1):.2f}% raw-equal), '
          f'0 non-relocation diffs, 0 overlaps, rebuild={rebuild}')
    return len(windows), tot, raw


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--generate', action='store_true')
    ap.add_argument('--deps', action='append', default=[], help='profile=deps_dir (repeatable)')
    ap.add_argument('--bucket', type=Path, default=ROOT / 'work/wave20/unattributed-b.json')
    ap.add_argument('--verify', action='store_true')
    ap.add_argument('--rebuild', action='store_true')
    args = ap.parse_args()
    if args.generate:
        deps = {}
        for d in args.deps:
            prof, path = d.split('=', 1)
            if prof not in PROFILES:
                raise SystemExit(f'Unknown profile {prof}')
            deps[prof] = Path(path)
        deps = {p: deps[p] for p in PROFILES if p in deps}
        generate(deps, args.bucket)
    else:
        verify(rebuild=args.rebuild)


if __name__ == '__main__':
    main()
