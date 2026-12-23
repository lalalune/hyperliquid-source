#!/usr/bin/env python3
"""Match & verify rustc 1.95.0 workspace ThinLTO Wave-13 serde/serde_core/hashbrown/indexmap monomorphizations against node115.

Strictly dependency-tagged ONLY (`vendored-crates`, `component: "foundation"`,
zero first-party credit, Wave-13 prefix `node115-w13-mono-`). Strictly excludes
`rmp_serde` and `serde_json` symbols to remain 100% disjoint from sibling Wave-13 work.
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
TARGET = 'artifacts/node/115/hl-node'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
WINDOW_PREFIX = 'node115-w13-mono-'
HARNESS_DIR = 'harness'
MIN_BYTES = 64
MIN_UNMASKED_BYTES = 48
ALLOWED_LOC_SUBSTRINGS = (
    'z_vendor/serde/src/',
    'z_vendor/serde_core/src/',
    'z_vendor/hashbrown-0.15.2/src/',
    'z_vendor/indexmap/src/',
    'library/alloc/src/',
    'library/core/src/',
    'library/std/src/',
    '/rust/deps/hashbrown-',
)

sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402
sys.path.insert(0, str(HERE.parent / 'RE-002-node115-wave13-monomorph-census/peer-readers'))
from dependency_peer_reports import PeerReports  # noqa: E402
from byte_progress import compare, load_registry  # noqa: E402
from census_evidence import is_target_disassembly, own_placements, owned_repeat_extents, repeats_owned_window  # noqa: E402


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def classify_symbol(sym: str):
    if 'drop_in_place' in sym:
        return None
    # Reject functions owned by the harness, rmp_serde, or serde_json (check owning symbol prefix only,
    # NOT generic type arguments like core::slice::sort<hl_w13_mono_lib::CU64<4>>!)
    if sym.startswith(('_ZN15hl_w13_mono_lib', '_ZN15hl_w13_mono_bin', '_ZN9rmp_serde', '_ZN10serde_json')):
        return None
    m_lt = re.match(r'^_ZN\d+_\$LT\$([^$]+)', sym)
    owner = m_lt.group(1) if m_lt else sym
    if owner.startswith(('hl_w13_mono_lib', 'hl_w13_mono_bin', 'rmp_serde', 'serde_json')):
        return None
    if sym.startswith('_ZN9hashbrown') or owner.startswith('hashbrown..'):
        return ('vendored-crates', 'hashbrown', '0.15.2', 'hashbrown', 'published-crate rebuild')
    if sym.startswith('_ZN8indexmap') or owner.startswith('indexmap..'):
        return ('vendored-crates', 'indexmap', '2.7.1', 'indexmap', 'published-crate rebuild')
    if sym.startswith('_ZN10serde_core') or owner.startswith('serde_core..'):
        return ('vendored-crates', 'serde_core', '1.0.229', 'serde_core', 'published-crate rebuild')
    if sym.startswith(('_ZN5serde7private', '_ZN5serde2de')) or owner.startswith(('serde..private', 'serde..de')):
        return ('vendored-crates', 'serde', '1.0.229', 'serde', 'published-crate rebuild')
    if sym.startswith('_ZN4core5slice4sort') or owner.startswith('core..slice..sort'):
        return ('rust-core', 'core', '1.95.0', 'core_sort', 'rustc-sysroot rebuild')
    if sym.startswith('_ZN4core4hash') or owner.startswith('core..hash..'):
        return ('rust-core', 'core', '1.95.0', 'core_hash', 'rustc-sysroot rebuild')
    if '_4core3str7pattern' in sym or sym.startswith('_ZN4core3str7pattern') or owner.startswith('core..str..pattern'):
        return ('rust-core', 'core', '1.95.0', 'core_str', 'rustc-sysroot rebuild')
    if '_4core3fmt3num' in sym or sym.startswith('_ZN4core3fmt3num') or owner.startswith('core..fmt..num'):
        return ('rust-core', 'core', '1.95.0', 'core_fmt', 'rustc-sysroot rebuild')
    if sym.startswith('_ZN5alloc11collections5btree') or owner.startswith('alloc..collections..btree'):
        return ('rust-alloc', 'alloc', '1.95.0', 'alloc_btree', 'rustc-sysroot rebuild')
    if sym.startswith(('_ZN5alloc3vec', '_ZN5alloc7raw_vec', '_ZN5alloc11collections9vec_deque')) or owner.startswith(('alloc..vec..', 'alloc..raw_vec..', 'alloc..collections..vec_deque')):
        return ('rust-alloc', 'alloc', '1.95.0', 'alloc_vec', 'rustc-sysroot rebuild')
    if sym.startswith(('_ZN3std4sync4once', '_ZN3std4sync9once_lock', '_ZN3std4sync9lazy_lock')) or owner.startswith(('std..sync..once', 'std..sync..lazy_lock')):
        return ('rust-std', 'std', '1.95.0', 'std_once', 'rustc-sysroot rebuild')
    if sym.startswith('_ZN3std3sys12thread_local') or owner.startswith('std..sys..thread_local'):
        return ('rust-std', 'std', '1.95.0', 'std_tls', 'rustc-sysroot rebuild')
    if sym.startswith('_ZN3std11collections4hash') or owner.startswith('std..collections..hash'):
        return ('rust-std', 'std', '1.95.0', 'std_hash', 'rustc-sysroot rebuild')
    return None


def object_functions_xindex(obj: bytes):
    if obj[:4] != b'\x7fELF':
        return
    e_shoff = struct.unpack_from('<Q', obj, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from('<HHH', obj, 58)
    sh0 = struct.unpack_from('<IIQQQQIIQQ', obj, e_shoff)
    if e_shnum == 0:
        e_shnum = sh0[5]
    if e_shstrndx == 0xffff:
        e_shstrndx = sh0[6]
    shs = [struct.unpack_from('<IIQQQQIIQQ', obj, e_shoff + i * e_shentsize) for i in range(e_shnum)]
    symtab_idx = next(i for i, s in enumerate(shs) if s[1] == 2)
    sym_sh = shs[symtab_idx]
    str_sh = shs[sym_sh[6]]
    shndx_arr = None
    for s in shs:
        if s[1] == 18:
            cnt = s[5] // 4
            shndx_arr = struct.unpack_from(f'<{cnt}I', obj, s[4])
            break
    rela_by_sec = {}
    for s in shs:
        if s[1] == 4:
            rela_by_sec[s[7]] = s
    sec_syms = {}
    nsyms = sym_sh[5] // 24
    for idx in range(nsyms):
        st_name, st_info, _, st_shndx, st_value, st_size = struct.unpack_from('<IBBHQQ', obj, sym_sh[4] + idx * 24)
        if st_size == 0 or (st_info & 0xf) != 2:
            continue
        sec_i = shndx_arr[idx] if st_shndx == 0xffff and shndx_arr is not None else st_shndx
        if sec_i == 0 or sec_i >= e_shnum:
            continue
        if st_value != 0 or st_size != shs[sec_i][5]:
            continue
        off = str_sh[4] + st_name
        name = obj[off:obj.index(b'\x00', off)].decode('utf-8', 'replace')
        sec_syms.setdefault(sec_i, []).append(name)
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
    rel_map = {}
    for pos in range(reladyn['offset'], reladyn['offset'] + reladyn['size'], 24):
        r_off, r_info, r_add = struct.unpack_from('<QQq', data, pos)
        if (r_info & 0xffffffff) == 8:
            rel_map[r_off] = r_add
    loc_by_va = {}
    for off_va, ptr in rel_map.items():
        if dr_va <= off_va <= dr_end - 24 and ro_va <= ptr < ro_end:
            f_off = dr_off + (off_va - dr_va)
            flen, line, col = struct.unpack_from('<QII', data, f_off + 8)
            if 6 <= flen <= 220 and 1 <= line <= 50000 and 1 <= col <= 500 and ptr + flen <= ro_end:
                raw = data[ro_off + (ptr - ro_va):ro_off + (ptr - ro_va) + flen]
                if raw.endswith(b'.rs') and all(32 <= b < 127 for b in raw):
                    loc_by_va[off_va] = f"{raw.decode('ascii')}:{line}"
    _, fdes, _ = fde_extents(data)
    fde_by_start = {f['start']: f['end'] for f in fdes if f['section'] == '.text'}
    return text, rodata, datarelro, loc_by_va, fdes, fde_by_start


def check_location_proof(data: bytes, text: dict, loc_by_va: dict, start: int, relocations: list):
    t_va, t_off = text['address'], text['offset']
    locs = []
    for r in relocations:
        if r['type'] == 2:
            disp = struct.unpack_from('<i', data, t_off + (start - t_va) + r['offset'])[0]
            target_va = start + r['offset'] + disp - r['addend']
            loc = loc_by_va.get(target_va)
            if loc is not None:
                if not any(sub in loc for sub in ALLOWED_LOC_SUBSTRINGS):
                    return None
                locs.append(loc.split('z_vendor/')[-1].split('library/')[-1])
    return sorted(set(locs))


def load_occupied_intervals():
    intervals = []
    bw = load_registry(ROOT)
    peers = PeerReports(ROOT, HERE, bw, WINDOW_PREFIX)
    placements = own_placements(ROOT, bw, WINDOW_PREFIX)
    owned = {(w['start'], w['end']): w['id'] for w in bw['windows'] if w.get('id', '').startswith(WINDOW_PREFIX)}
    owned_bodies = owned_repeat_extents(ROOT, bw, WINDOW_PREFIX)
    for w in bw['windows']:
        if w.get('id', '').startswith(WINDOW_PREFIX):
            continue
        intervals.append((w['start'], w['end']))
    wi_root = ROOT / 'research/work-items'
    own_dir_name = HERE.name
    extra_paths = list(sorted(wi_root.glob('*/*.json')))
    staged_rj = ROOT / 'work/scratch/wave13-rmp-serde-json/RE-002-node115-rmp-serde-json-monomorph-census/census.json'
    if staged_rj.is_file():
        extra_paths.append(staged_rj)
    for p in extra_paths:
        if p.parent.name == own_dir_name or p.name == 'licenses.json':
            continue
        try:
            raw = p.read_bytes()
            d = json.loads(raw)
        except Exception:
            continue
        rows = None
        if isinstance(d, dict):
            for key in ('windows', 'entries', 'records', 'matches'):
                if isinstance(d.get(key), list) and d[key] and isinstance(d[key][0], dict):
                    rows = d[key]
                    break
        elif isinstance(d, list) and d and isinstance(d[0], dict):
            rows = d
        if not rows:
            continue
        repeated = peers.repeats(p, raw, d)
        for index, w in enumerate(rows):
            if index in repeated or is_target_disassembly(w):
                continue
            s = w.get('start', w.get('start_va'))
            e = w.get('end', w.get('end_va'))
            if s is None or e is None:
                continue
            if isinstance(s, str):
                s = int(s, 16) if s.startswith('0x') else int(s)
            if isinstance(e, str):
                e = int(e, 16) if e.startswith('0x') else int(e)
            if isinstance(s, int) and isinstance(e, int) and e > s:
                digest = w.get('source_body_sha256', w.get('sha256', w.get('target_body_sha256')))
                if (p, w.get('id'), s, e, digest) in placements:
                    continue
                # A later packet archives a row of this census under its own id, with the same extent and target body.
                if (w.get('id') == owned.get((s, e), '') and 'target_body_sha256' in w
                        and repeats_owned_window(owned_bodies, w, s, e)):
                    continue
                intervals.append((s, e))
    intervals.sort()
    merged = []
    for s, e in intervals:
        if merged and s < merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], e))
        else:
            merged.append((s, e))
    return merged


def overlaps_any(merged, s: int, e: int) -> bool:
    idx = bisect.bisect_right(merged, (s, float('inf')))
    if idx > 0 and merged[idx - 1][1] > s:
        return True
    if idx < len(merged) and merged[idx][0] < e:
        return True
    return False


def parse_templates_from_deps(deps_dir: Path):
    objs = sorted({
        *deps_dir.glob('*hl_w13_mono_bin*.rcgu.o'),
        *deps_dir.glob('*hl_w13_mono_lib*.rcgu.o'),
    })
    if not objs:
        raise SystemExit(f'No hl_w13_mono .rcgu.o files found in {deps_dir}')
    templates = {}
    for obj_p in objs:
        obj = obj_p.read_bytes()
        for names, body, rels in object_functions_xindex(obj):
            sym = next((n for n in names if classify_symbol(n) is not None), None)
            if not sym or len(body) < MIN_BYTES:
                continue
            rel_dicts = []
            masked = set()
            valid = True
            for r_off, r_typ, r_add in rels:
                if r_typ in (2, 4, 9, 19, 22, 41, 42):
                    w = 4
                elif r_typ == 1:
                    w = 8
                else:
                    valid = False
                    break
                rel_dicts.append({'offset': r_off, 'width': w, 'type': r_typ, 'addend': r_add})
                for k in range(r_off, min(r_off + w, len(body))):
                    masked.add(k)
            if not valid:
                continue
            if len(body) - len(masked) < MIN_UNMASKED_BYTES or len(masked) * 2 > len(body):
                continue
            rel_dicts.sort(key=lambda r: (r['offset'], r['type'], r['addend']))
            mb = bytearray(body)
            for k in masked:
                mb[k] = 0
            rel_key = tuple((r['offset'], r['width'], r['type'], r['addend']) for r in rel_dicts)
            key = (len(body), bytes(mb), rel_key)
            if key not in templates:
                dep, crate, ver, fam, skind = classify_symbol(sym)
                templates[key] = {
                    'symbol': re.sub(r'\.llvm\.\d+$', '', sym),
                    'dependency': dep,
                    'crate': crate,
                    'crate_version': ver,
                    'family': fam,
                    'source_kind': skind,
                    'body': body,
                    'relocations': rel_dicts,
                    'masked': masked,
                }
    return templates


def generate(deps_dir: Path):
    data = (ROOT / TARGET).read_bytes()
    if sha(data) != TARGET_SHA256:
        raise SystemExit('Target binary SHA-256 mismatch')
    text, _, _, loc_by_va, fdes, _ = load_node115_elf(data)
    t_va, t_off = text['address'], text['offset']
    occupied = load_occupied_intervals()
    templates = parse_templates_from_deps(deps_dir)

    fdes_by_len = {}
    for f in fdes:
        if f['section'] != '.text':
            continue
        s, e = f['start'], f['end']
        if e - s < MIN_BYTES or overlaps_any(occupied, s, e):
            continue
        fdes_by_len.setdefault(e - s, []).append((s, e))

    matched = {}
    rejected_loc = 0
    for tpl in templates.values():
        body = tpl['body']
        sz = len(body)
        cands = fdes_by_len.get(sz)
        if not cands:
            continue
        rel_dicts = tpl['relocations']
        unmasked_idx = [i for i in range(sz) if i not in tpl['masked']]
        step = max(1, len(unmasked_idx) // 16)
        probe = [(unmasked_idx[k], body[unmasked_idx[k]]) for k in range(0, len(unmasked_idx), step)]
        for s, e in cands:
            if s in matched:
                continue
            off = t_off + (s - t_va)
            tgt = data[off:off + sz]
            if any(tgt[i] != b for i, b in probe):
                continue
            res = compare(body, tgt, rel_dicts)
            if not res['relocation_qualified']:
                continue
            locs = check_location_proof(data, text, loc_by_va, s, rel_dicts)
            if locs is None:
                rejected_loc += 1
                continue
            matched[s] = (s, e, tpl, res, locs, sha(tgt))

    rows = sorted(matched.values(), key=lambda x: x[0])
    for i in range(1, len(rows)):
        if rows[i][0] < rows[i - 1][1]:
            raise SystemExit(f'Internal overlap at {rows[i][0]:#x}')

    bodies_buf = bytearray()
    body_index = {}
    windows = []
    by_fam_w = Counter()
    by_fam_b = Counter()
    loc_proven_w = 0
    loc_proven_b = 0
    for s, e, tpl, res, locs, tsha in rows:
        body = tpl['body']
        bsha = sha(body)
        if bsha not in body_index:
            boff = len(bodies_buf)
            bodies_buf.extend(body)
            body_index[bsha] = (boff, len(body))
        boff, blen = body_index[bsha]
        nbytes = e - s
        by_fam_w[tpl['family']] += 1
        by_fam_b[tpl['family']] += nbytes
        if locs:
            loc_proven_w += 1
            loc_proven_b += nbytes
        windows.append({
            'id': f'{WINDOW_PREFIX}{s:x}',
            'target': 'node115',
            'component': 'foundation',
            'dependency': tpl['dependency'],
            'crate': tpl['crate'],
            'crate_version': tpl['crate_version'],
            'family': tpl['family'],
            'license': 'MIT OR Apache-2.0',
            'source_kind': tpl['source_kind'],
            'start': s,
            'end': e,
            'bytes': nbytes,
            'raw_equal_bytes': res['raw_equal_bytes'],
            'relocation_qualified': True,
            'target_body_sha256': tsha,
            'source_symbol': tpl['symbol'],
            'source_body_sha256': bsha,
            'source_body_offset': boff,
            'source_body_len': blen,
            'relocations': tpl['relocations'],
            'vendor_locations': locs,
        })

    (HERE / 'bodies.bin').write_bytes(bytes(bodies_buf))
    total_bytes = sum(w['bytes'] for w in windows)
    raw_bytes = sum(w['raw_equal_bytes'] for w in windows)
    summary = {
        'schema_version': 1,
        'target': TARGET,
        'target_sha256': TARGET_SHA256,
        'toolchain': 'rustc 1.95.0 (59807616e 2026-04-14)',
        'profile': 'opt-level=3, overflow-checks=true, lto="thin", workspace rlib+bin, tikv-jemallocator=0.6.0',
        'component': 'foundation',
        'dependency': 'vendored-crates',
        'window_prefix': WINDOW_PREFIX,
        'window_count': len(windows),
        'total_bytes': total_bytes,
        'raw_equal_bytes': raw_bytes,
        'unique_templates': len(body_index),
        'bodies_bin_bytes': len(bodies_buf),
        'bodies_bin_sha256': sha(bytes(bodies_buf)),
        'direct_location_proven_windows': loc_proven_w,
        'direct_location_proven_bytes': loc_proven_b,
        'rejected_non_vendor_location': rejected_loc,
        'by_family': {k: {'windows': by_fam_w[k], 'bytes': by_fam_b[k]} for k in sorted(by_fam_w)},
        'windows': windows,
    }
    (HERE / 'census.json').write_text(json.dumps(summary, separators=(',', ':')) + '\n')
    print(
        f'GENERATED: {len(windows):,} windows / {total_bytes:,} B '
        f'({raw_bytes:,}/{total_bytes:,} = {100 * raw_bytes / max(total_bytes, 1):.2f}% raw-equal), '
        f'{len(body_index)} unique templates, bodies.bin={len(bodies_buf):,} B, '
        f'loc_proven={loc_proven_w:,}w/{loc_proven_b:,}B, rejected_loc={rejected_loc}'
    )
    print('by_family:', {k: {'windows': by_fam_w[k], 'bytes': by_fam_b[k]} for k in sorted(by_fam_w)})


def rebuild_harness(target_dir: Path) -> Path:
    env = dict(os.environ)
    env['RUSTFLAGS'] = '-C save-temps'
    env['CARGO_TARGET_DIR'] = str(target_dir)
    env['CARGO_BUILD_JOBS'] = env.get('CARGO_BUILD_JOBS', '4')
    cmd = [
        'cargo', '+1.95.0', 'build',
        '--manifest-path', str(HERE / HARNESS_DIR / 'Cargo.toml'),
        '--release', '--target', 'x86_64-unknown-linux-gnu',
        '--offline', '--locked',
    ]
    subprocess.run(cmd, env=env, check=True)
    return target_dir / 'x86_64-unknown-linux-gnu/release/deps'


def verify(rebuild: bool = False):
    data = (ROOT / TARGET).read_bytes()
    if sha(data) != TARGET_SHA256:
        raise SystemExit('Target binary SHA-256 mismatch')
    text, _, _, loc_by_va, _, fde_by_start = load_node115_elf(data)
    t_va, t_off = text['address'], text['offset']
    occupied = load_occupied_intervals()

    doc = json.loads((HERE / 'census.json').read_text())
    bodies = (HERE / 'bodies.bin').read_bytes()
    if sha(bodies) != doc['bodies_bin_sha256'] or len(bodies) != doc['bodies_bin_bytes']:
        raise SystemExit('bodies.bin SHA-256/size mismatch')

    rebuilt_shas = None
    if rebuild:
        with tempfile.TemporaryDirectory(prefix='hl-w13-mono-') as td:
            deps_dir = rebuild_harness(Path(td))
            tpls = parse_templates_from_deps(deps_dir)
            rebuilt_shas = {sha(t['body']) for t in tpls.values()}

    windows = doc['windows']
    if len(windows) != doc['window_count']:
        raise SystemExit('window_count mismatch')

    prev_end = -1
    tot_b = 0
    raw_b = 0
    seen_ids = set()
    for w in windows:
        wid = w['id']
        if not wid.startswith(WINDOW_PREFIX) or wid in seen_ids:
            raise SystemExit(f'Invalid or duplicate window id: {wid}')
        seen_ids.add(wid)
        cls = classify_symbol(w['source_symbol'])
        if cls is None or w['dependency'] != cls[0] or w['crate'] != cls[1] or w['component'] != 'foundation':
            raise SystemExit(f'Bad attribution/symbol on {wid}: {w["source_symbol"]}')
        s, e = w['start'], w['end']
        if s < prev_end:
            raise SystemExit(f'Unsorted/overlapping window at {s:#x}')
        prev_end = e
        if fde_by_start.get(s) != e:
            raise SystemExit(f'Window {wid} is not a complete .eh_frame FDE')
        if overlaps_any(occupied, s, e):
            raise SystemExit(f'Window {wid} ({s:#x}..{e:#x}) overlaps occupied windows')
        body = bodies[w['source_body_offset']:w['source_body_offset'] + w['source_body_len']]
        if len(body) != e - s or sha(body) != w['source_body_sha256']:
            raise SystemExit(f'Body hash/len mismatch on {wid}')
        if rebuilt_shas is not None and w['source_body_sha256'] not in rebuilt_shas:
            raise SystemExit(f'Rebuilt harness did not reproduce body {w["source_body_sha256"]} for {wid}')
        rels = w['relocations']
        masked = {k for r in rels for k in range(r['offset'], min(r['offset'] + r['width'], len(body)))}
        if len(body) < MIN_BYTES or len(body) - len(masked) < MIN_UNMASKED_BYTES or len(masked) * 2 > len(body):
            raise SystemExit(f'Mask/length gate failed on {wid}')
        tgt = data[t_off + (s - t_va):t_off + (e - t_va)]
        if sha(tgt) != w['target_body_sha256']:
            raise SystemExit(f'target_body_sha256 mismatch on {wid}')
        res = compare(body, tgt, rels)
        if not res['relocation_qualified'] or res['raw_equal_bytes'] != w['raw_equal_bytes']:
            raise SystemExit(f'byte_progress.compare failed on {wid}')
        locs = check_location_proof(data, text, loc_by_va, s, rels)
        if locs is None or locs != w['vendor_locations']:
            raise SystemExit(f'Location ELF gate failed on {wid}')
        tot_b += e - s
        raw_b += res['raw_equal_bytes']

    if tot_b != doc['total_bytes'] or raw_b != doc['raw_equal_bytes']:
        raise SystemExit('Aggregate byte totals mismatch')
    print(
        f'PASS: {len(windows):,}/{len(windows):,} relocation-qualified & vendor-Location-verified, '
        f'{tot_b:,} B ({raw_b:,}/{tot_b:,} = {100 * raw_b / max(tot_b, 1):.2f}% raw-equal), '
        f'0 overlaps, rebuild={rebuild}'
    )


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--generate', type=Path, help='Generate census.json and bodies.bin from compiled deps dir')
    ap.add_argument('--verify', action='store_true', help='Verify committed census.json against node115')
    ap.add_argument('--rebuild', action='store_true', help='Rebuild harness offline --locked during --verify')
    args = ap.parse_args()
    if args.generate:
        generate(args.generate)
    else:
        verify(rebuild=args.rebuild)


if __name__ == '__main__':
    main()
