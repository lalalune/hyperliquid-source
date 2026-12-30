#!/usr/bin/env python3
"""RE-002 Wave-20 sysroot monomorphisation census for node #115.

--generate DEPS : parse the ThinLTO post-link .rcgu.o objects of the harness
                  (cargo +1.95.0 build with RUSTFLAGS='-C save-temps'), keep complete
                  function sections whose symbol is an unmodified rustc 1.95.0
                  core/alloc/std generic, and match them against complete node #115
                  .eh_frame .text FDEs that are not yet in research/byte-windows.json.
--finalize ROOT : keep only committed windows whose body is reproduced bit-for-bit by the
                  current harness built under ROOT/cg<N> (build.sh), compact bodies.bin to
                  the referenced bodies and recompute the summary.  Used once to finalize
                  the packet after the Wave-20 miner was interrupted (see README.md).
--verify        : re-derive every committed window from bodies.bin + the target.
--rebuild       : with --verify, rebuild the harness offline into a fresh temporary
                  directory (created under --rebuild-root when given) and require every committed body to be reproduced
                  bit-for-bit by the CGU build recorded for it.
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
# Overlap baseline is the pre-Wave-20 registry: windows from sibling Wave-20
# packets (including this one) are excluded here, and cross-packet duplicates
# are resolved and verified by RE-001-node115-wave20-consolidation.
WAVE20_PREFIX = 'node115-w20-'
REL = HERE.relative_to(ROOT).as_posix()
TARGET = 'artifacts/node/115/hl-node'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
FDE_TSV = 'work/index/node-115-fde.tsv'
WINDOW_PREFIX = 'node115-w20-sysroot-mono-'
# Harness builds pooled by the census: RUSTFLAGS='-C save-temps -C codegen-units=<cg>'.
BUILDS = ('16', '1', '2', '8', '32')
HARNESS_NAMES = ('hl_w20_sm_lib', 'hl_w20_sm_bin')
MIN_BYTES = 64
MIN_UNMASKED_BYTES = 48
TOOLCHAIN = 'rustc 1.95.0 (59807616e 2026-04-14)'
PROFILE = ('x86_64-unknown-linux-gnu, opt-level=3, overflow-checks=true, lto="thin", '
           'workspace rlib+bin, tikv-jemallocator=0.6.0 global allocator, --offline --locked')
WINDOW_KEYS = {'id', 'label', 'component', 'dependency', 'target', 'start', 'end', 'target_body_sha256',
               'source', 'source_kind', 'boundary_basis', 'evidence', 'relocations'}
DEPENDENCY = {'alloc': 'rust-alloc', 'core': 'rust-core', 'std': 'rust-std'}
BOUNDARY = ('Complete .eh_frame .text FDE matched to an unmodified rustc 1.95.0 sysroot generic '
            'instantiated by the Wave-20 layout-derived harness (workspace ThinLTO, jemalloc) '
            'with PIE .data.rel.ro Location gate')

sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402
from byte_progress import compare  # noqa: E402


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------- symbols

def legacy_path(sym: str):
    """Split a legacy-mangled Rust symbol into decoded path components."""
    m = re.match(r'^_ZN(.*)E$', re.sub(r'\.llvm\.\d+$', '', sym))
    if not m:
        return None
    rest, parts = m.group(1), []
    while rest:
        n = re.match(r'^(\d+)', rest)
        if not n:
            return None
        k = int(n.group(1))
        rest = rest[len(n.group(1)):]
        parts.append(rest[:k])
        rest = rest[k:]
    if parts and re.fullmatch(r'h[0-9a-f]{16}', parts[-1]):
        parts = parts[:-1]
    return parts


def decode(part: str) -> str:
    for a, b in (('$LT$', '<'), ('$GT$', '>'), ('$C$', ','), ('$u20$', ' '), ('$RF$', '&'),
                 ('$BP$', '*'), ('$u5b$', '['), ('$u5d$', ']'), ('$u3b$', ';'), ('$u7b$', '{'),
                 ('$u7d$', '}'), ('$LP$', '('), ('$RP$', ')'), ('$u27$', "'"), ('..', '::')):
        part = part.replace(a, b)
    return part[1:] if part.startswith('_<') else part


def demangle(sym: str) -> str:
    parts = legacy_path(sym)
    return '::'.join(decode(p) for p in parts) if parts else sym


def classify_symbol(sym: str):
    """Return (dependency, crate) for an unmodified sysroot generic, else None.

    Harness-owned functions (closures, impls on harness types) are rejected.
    drop_in_place glue is admitted only when the dropped type is itself a
    sysroot collection (the glue is the collection's own Drop impl inlined);
    harness layout carriers (Tg/Dn/Dv) may then appear as its generic arguments,
    and calls to their out-of-line destructors are relocation-masked call sites.
    """
    parts = legacy_path(sym)
    if not parts:
        return None
    text = demangle(sym)
    head = decode(parts[0])
    if head.startswith('<'):
        owner = head[1:].split('::', 1)[0].lstrip('&*')
    else:
        owner = head
    if owner == 'core' and len(parts) >= 3 and parts[1] == 'ptr' and parts[2].startswith('drop_in_place'):
        inner = decode(parts[2])[len('drop_in_place<'):]
        owner = inner.split('::', 1)[0].lstrip('&*')
        if owner not in ('alloc', 'std'):
            return None
    if owner not in DEPENDENCY or owner in HARNESS_NAMES:
        return None
    # Harness type names may appear only as generic arguments of sysroot drop glue.
    if any(h in text for h in HARNESS_NAMES) and not (len(parts) >= 3 and parts[1] == 'ptr'
                                                      and parts[2].startswith('drop_in_place')):
        return None
    if '{{closure}}' in text or 'closure' in text:
        return None
    return DEPENDENCY[owner], owner


# ---------------------------------------------------------------- objects

def object_functions(obj: bytes):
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


def harness_objects(deps_dir: Path):
    objs = sorted(p for p in deps_dir.glob('hl_w20_sm_bin-*.rcgu.o')
                  if '.hl_w20_sm_lib-' in p.name or '.hl_w20_sm_bin.' in p.name)
    if not objs:
        raise SystemExit(f'No post-ThinLTO hl_w20_sm_bin objects found in {deps_dir}')
    return objs


def parse_templates(deps_dir: Path, build: str = 'cg16', templates=None):
    templates = {} if templates is None else templates
    for obj_p in harness_objects(deps_dir):
        for names, body, rels in object_functions(obj_p.read_bytes()):
            sym = next((n for n in names if classify_symbol(n) is not None), None)
            if not sym or len(body) < MIN_BYTES:
                continue
            rel_dicts, masked, valid = [], set(), True
            for r_off, r_typ, r_add in rels:
                if r_typ not in (2, 4, 9, 41, 42):
                    valid = False
                    break
                rel_dicts.append({'offset': r_off, 'width': 4, 'kind': r_typ, 'addend': r_add})
                masked.update(range(r_off, r_off + 4))
            if not valid or len(body) - len(masked) < MIN_UNMASKED_BYTES or len(masked) * 2 > len(body):
                continue
            rel_dicts.sort(key=lambda r: (r['offset'], r['kind'], r['addend']))
            mb = bytearray(body)
            for k in masked:
                mb[k] = 0
            key = (bytes(mb), tuple((r['offset'], r['kind'], r['addend']) for r in rel_dicts))
            if key not in templates:
                dep, crate = classify_symbol(sym)
                templates[key] = {'symbol': re.sub(r'\.llvm\.\d+$', '', sym), 'dependency': dep,
                                  'crate': crate, 'body': body, 'relocations': rel_dicts,
                                  'masked': masked, 'build': build}
    return templates


# ---------------------------------------------------------------- target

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
        flen, line, _col = struct.unpack_from('<QII', data, dr_off + (r_off - dr_va) + 8)
        if 6 <= flen <= 220 and 1 <= line <= 50000 and r_add + flen <= ro_end:
            raw = data[ro_off + (r_add - ro_va):ro_off + (r_add - ro_va) + flen]
            if raw.endswith(b'.rs') and all(32 <= b < 127 for b in raw):
                loc_by_va[r_off] = f"{raw.decode('ascii')}:{line}"
    _, fdes, _ = fde_extents(data)
    fde_by_start = {f['start']: f['end'] for f in fdes if f['section'] == '.text'}
    return data, text, loc_by_va, fde_by_start


def tsv_fdes():
    out = {}
    with open(ROOT / FDE_TSV) as fh:
        next(fh)
        for line in fh:
            c = line.rstrip('\n').split('\t')
            if c[3] == '.text':
                out[int(c[0], 16)] = int(c[1], 16)
    return out


def sysroot_location(loc: str) -> bool:
    return loc.startswith('/rustc/') and '/library/' in loc


def location_proof(data, text, loc_by_va, start, relocations):
    """Sorted Location strings referenced by PC32 relocations; None on non-sysroot leakage."""
    t_va, t_off = text['address'], text['offset']
    locs = []
    for r in relocations:
        if r['kind'] != 2:
            continue
        disp = struct.unpack_from('<i', data, t_off + (start - t_va) + r['offset'])[0]
        loc = loc_by_va.get(start + r['offset'] + disp - r['addend'])
        if loc is not None:
            if not sysroot_location(loc):
                return None
            locs.append(loc)
    return sorted(set(locs))


def occupied_intervals():
    bw = json.loads((ROOT / 'research/byte-windows.json').read_text(encoding="utf-8"))
    ivs = sorted((w['start'], w['end']) for w in bw['windows']
                 if w.get('target') == 'node115' and not w['id'].startswith(WAVE20_PREFIX))
    merged = []
    for s, e in ivs:
        if merged and s < merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], e))
        else:
            merged.append((s, e))
    return merged


def overlaps_any(merged, s, e):
    i = bisect.bisect_right(merged, (s, float('inf')))
    return (i > 0 and merged[i - 1][1] > s) or (i < len(merged) and merged[i][0] < e)


def family(symbol: str) -> str:
    t = demangle(symbol)
    for key, name in (('btree', 'alloc::collections::btree'), ('vec_deque', 'alloc::collections::vec_deque'),
                      ('raw_vec', 'alloc::raw_vec'), ('slice::sort', 'core::slice::sort'),
                      ('alloc::vec', 'alloc::vec'), ('hash', 'std::collections::hash')):
        if key in t:
            return name
    return t.split('::')[0]


# ---------------------------------------------------------------- generate

def deps_of(root: Path, cg: str) -> Path:
    return root / f'cg{cg}' / 'x86_64-unknown-linux-gnu/release/deps'


def generate(root: Path):
    data, text, loc_by_va, fde_by_start = load_target()
    t_va, t_off = text['address'], text['offset']
    occupied = occupied_intervals()
    templates = {}
    for cg in BUILDS:
        parse_templates(deps_of(root, cg), f'cg{cg}', templates)
    by_len = {}
    for s, e in fde_by_start.items():
        if e - s >= MIN_BYTES and not overlaps_any(occupied, s, e):
            by_len.setdefault(e - s, []).append(s)
    matched, rejected_loc = {}, 0
    for tpl in templates.values():
        body = tpl['body']
        sz = len(body)
        cands = by_len.get(sz)
        if not cands:
            continue
        unm = [i for i in range(sz) if i not in tpl['masked']]
        step = max(1, len(unm) // 24)
        probe = [(i, body[i]) for i in unm[::step]]
        for s in cands:
            if s in matched:
                continue
            off = t_off + (s - t_va)
            if any(data[off + i] != b for i, b in probe):
                continue
            tgt = data[off:off + sz]
            res = compare(body, tgt, tpl['relocations'])
            if not res['relocation_qualified']:
                continue
            locs = location_proof(data, text, loc_by_va, s, tpl['relocations'])
            if locs is None:
                rejected_loc += 1
                continue
            matched[s] = (s, s + sz, tpl, res, locs, sha(tgt))
    rows = sorted(matched.values(), key=lambda r: r[0])
    for a, b in zip(rows, rows[1:]):
        if b[0] < a[1]:
            raise SystemExit(f'Internal overlap at {b[0]:#x}')

    bodies, body_index, windows, records = bytearray(), {}, [], []
    for s, e, tpl, res, locs, tsha in rows:
        body = tpl['body']
        bsha = sha(body)
        if bsha not in body_index:
            body_index[bsha] = len(bodies)
            bodies.extend(body)
        boff = body_index[bsha]
        i = len(records)
        records.append({'start': s, 'end': e, 'source_offset': boff, 'source_body_sha256': bsha,
                        'symbol': tpl['symbol'], 'demangled': demangle(tpl['symbol']),
                        'family': family(tpl['symbol']), 'dependency': tpl['dependency'],
                        'build': tpl['build'],
                        'raw_equal_bytes': res['raw_equal_bytes'], 'locations': locs,
                        'relocations': tpl['relocations']})
        windows.append({
            'id': f'{WINDOW_PREFIX}{s:x}',
            'label': f'rustc 1.95.0 {demangle(tpl["symbol"])}'[:300],
            'component': 'foundation',
            'dependency': tpl['dependency'],
            'target': 'node115',
            'start': s,
            'end': e,
            'target_body_sha256': tsha,
            'source': {'path': f'{REL}/bodies.bin', 'encoding': 'binary', 'offset': boff, 'body_sha256': bsha},
            'source_kind': 'sysroot-crate rebuild',
            'boundary_basis': BOUNDARY,
            'evidence': f'{REL}/windows.json',
            'relocations': {'path': f'{REL}/windows.json', 'pointer': ['records', i, 'relocations']},
        })
    (HERE / 'bodies.bin').write_bytes(bytes(bodies))
    total = sum(r['end'] - r['start'] for r in records)
    raw = sum(r['raw_equal_bytes'] for r in records)
    doc = {
        'schema_version': 1,
        'work_item': HERE.name,
        'target_binary': {'path': TARGET, 'sha256': TARGET_SHA256},
        'toolchain': TOOLCHAIN,
        'profile': PROFILE,
        'window_prefix': WINDOW_PREFIX,
        'summary': summarize(records, bytes(bodies), {'rejected_non_sysroot_location': rejected_loc,
                                                      'templates_considered': len(templates)}),
        'windows': windows,
        'records': records,
    }
    (HERE / 'windows.json').write_text(json.dumps(doc, indent=1) + '\n', encoding="utf-8")
    print(f'GENERATED {len(windows)} windows / {total:,} B (raw-equal {raw:,} B), '
          f'{len(body_index)} unique bodies ({len(bodies):,} B), templates={len(templates)}, '
          f'rejected_loc={rejected_loc}')
    print(json.dumps(doc['summary']['by_family']))


# ---------------------------------------------------------------- verify

def built_bodies(root: Path):
    """{body sha256: [cg builds that emit it]} from existing harness builds under root."""
    out = {}
    for cg in BUILDS:
        for t in parse_templates(deps_of(root, cg), f'cg{cg}').values():
            out.setdefault(sha(t['body']), []).append(f'cg{cg}')
    return out


def rebuild_harness(root: Path):
    for cg in BUILDS:
        subprocess.run([str(HERE / 'harness/build.sh'), cg, str(root)], check=True)
    return built_bodies(root)


def summarize(records, bodies: bytes, extra=None):
    by_dep, by_fam = Counter(), Counter()
    for r in records:
        by_dep[r['dependency']] += r['end'] - r['start']
        by_fam[r['family']] += r['end'] - r['start']
    out = {
        'windows': len(records), 'bytes': sum(r['end'] - r['start'] for r in records),
        'raw_equal_bytes': sum(r['raw_equal_bytes'] for r in records),
        'raw_equal_windows': sum(1 for r in records if r['raw_equal_bytes'] == r['end'] - r['start']),
        'unique_bodies': len({r['source_body_sha256'] for r in records}), 'bodies_bin_bytes': len(bodies),
        'bodies_bin_sha256': sha(bodies),
        'location_proven_windows': sum(1 for r in records if r['locations']),
        'by_dependency': {k: {'windows': sum(1 for r in records if r['dependency'] == k), 'bytes': v}
                          for k, v in sorted(by_dep.items())},
        'by_family': {k: {'windows': sum(1 for r in records if r['family'] == k), 'bytes': v}
                      for k, v in sorted(by_fam.items())},
        'by_build': dict(sorted(Counter(r['build'] for r in records).items())),
    }
    out.update(extra or {})
    return out


def finalize(root: Path):
    """Prune the interrupted miner's windows to those the current harness reproduces."""
    doc = json.loads((HERE / 'windows.json').read_text(encoding="utf-8"))
    old = (HERE / 'bodies.bin').read_bytes()
    built = built_bodies(root)
    keep_w, keep_r, new, index = [], [], bytearray(), {}
    dropped = Counter()
    for w, r in zip(doc['windows'], doc['records']):
        bsha = w['source']['body_sha256']
        body = old[w['source']['offset']:w['source']['offset'] + (w['end'] - w['start'])]
        if sha(body) != bsha or bsha not in built:
            dropped['windows'] += 1
            dropped['bytes'] += w['end'] - w['start']
            continue
        if bsha not in index:
            index[bsha] = len(new)
            new.extend(body)
        i = len(keep_r)
        r = dict(r, source_offset=index[bsha], build=built[bsha][0])
        w = dict(w, source=dict(w['source'], offset=index[bsha]),
                 relocations=dict(w['relocations'], pointer=['records', i, 'relocations']))
        keep_w.append(w)
        keep_r.append(r)
    prev = doc['summary']
    miner = {k: prev[k] for k in ('windows', 'bytes', 'raw_equal_bytes', 'unique_bodies', 'bodies_bin_sha256',
                                  'templates_considered', 'rejected_non_sysroot_location') if k in prev}
    miner = prev.get('interrupted_miner_run', miner)
    doc['windows'], doc['records'] = keep_w, keep_r
    doc['summary'] = summarize(keep_r, bytes(new), {
        'interrupted_miner_run': miner,
        'dropped_not_reproduced_by_current_harness': {'windows': dropped['windows'], 'bytes': dropped['bytes']},
    })
    (HERE / 'bodies.bin').write_bytes(bytes(new))
    (HERE / 'windows.json').write_text(json.dumps(doc, indent=1) + '\n', encoding="utf-8")
    print(f'FINALIZED {len(keep_w)} windows ({doc["summary"]["bytes"]:,} B); dropped {dropped["windows"]} '
          f'windows / {dropped["bytes"]:,} B whose body the current harness does not reproduce')


def verify(rebuild=False, bodies_override=None, doc=None, rebuild_root=None):
    data, text, loc_by_va, fde_by_start = load_target()
    t_va, t_off = text['address'], text['offset']
    tsv = tsv_fdes()
    occupied = occupied_intervals()
    doc = doc if doc is not None else json.loads((HERE / 'windows.json').read_text(encoding="utf-8"))
    bodies = bodies_override if bodies_override is not None else (HERE / 'bodies.bin').read_bytes()
    summ = doc['summary']
    if doc['target_binary']['sha256'] != TARGET_SHA256:
        raise SystemExit('Packet bound to wrong target digest')
    if sha(bodies) != summ['bodies_bin_sha256'] or len(bodies) != summ['bodies_bin_bytes']:
        raise SystemExit('bodies.bin SHA-256/size mismatch')
    rebuilt = None
    if rebuild:
        # Always a fresh, empty target directory (optionally placed under rebuild_root).
        if rebuild_root is not None:
            Path(rebuild_root).mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix='hl-w20-sm-', dir=rebuild_root) as td:
            rebuilt = rebuild_harness(Path(td))
    windows, records = doc['windows'], doc['records']
    # bodies.bin must be exactly the referenced unique bodies (no orphan bytes).
    spans = sorted({(w['source']['offset'], w['end'] - w['start']) for w in windows})
    pos = 0
    for off, n in spans:
        if off != pos:
            raise SystemExit(f'bodies.bin has unreferenced or overlapping bytes at {pos:#x}')
        pos = off + n
    if pos != len(bodies):
        raise SystemExit('bodies.bin has unreferenced trailing bytes')
    if len(windows) != len(records) or len(windows) != summ['windows']:
        raise SystemExit('window/record count mismatch')
    prev_end, total, raw, ids = -1, 0, 0, set()
    for i, (w, r) in enumerate(zip(windows, records)):
        wid, s, e = w['id'], w['start'], w['end']
        if set(w) != WINDOW_KEYS or type(s) is not int or type(e) is not int:
            raise SystemExit(f'{wid}: not the research/byte-windows.json entry schema')
        if (w['source']['path'] != f'{REL}/bodies.bin' or w['evidence'] != f'{REL}/windows.json'
                or w['relocations']['path'] != f'{REL}/windows.json'):
            raise SystemExit(f'{wid}: source/evidence/relocations path mismatch')
        if not wid.startswith(WINDOW_PREFIX) or wid in ids or wid != f'{WINDOW_PREFIX}{s:x}':
            raise SystemExit(f'Bad/duplicate window id {wid}')
        ids.add(wid)
        if w['target'] != 'node115' or w['component'] != 'foundation':
            raise SystemExit(f'{wid}: wrong target/component')
        cls = classify_symbol(r['symbol'])
        if cls is None or cls[0] != w['dependency'] or r['dependency'] != w['dependency']:
            raise SystemExit(f'{wid}: symbol is not an admitted sysroot generic')
        if (r['start'], r['end']) != (s, e) or w['relocations']['pointer'] != ['records', i, 'relocations']:
            raise SystemExit(f'{wid}: record/pointer mismatch')
        if s < prev_end:
            raise SystemExit(f'{wid}: unsorted or overlapping windows')
        prev_end = e
        if fde_by_start.get(s) != e or tsv.get(s) != e:
            raise SystemExit(f'{wid}: not a complete .eh_frame .text FDE')
        if overlaps_any(occupied, s, e):
            raise SystemExit(f'{wid}: overlaps research/byte-windows.json')
        src = w['source']
        if src['offset'] != r['source_offset'] or src['body_sha256'] != r['source_body_sha256']:
            raise SystemExit(f'{wid}: source/record mismatch')
        body = bodies[src['offset']:src['offset'] + (e - s)]
        if len(body) != e - s or sha(body) != src['body_sha256']:
            raise SystemExit(f'{wid}: source body hash/length mismatch')
        if rebuilt is not None and r['build'] not in rebuilt.get(src['body_sha256'], ()):
            raise SystemExit(f'{wid}: rebuilt harness ({r["build"]}) did not reproduce body')
        rels = r['relocations']
        masked = {k for x in rels for k in range(x['offset'], x['offset'] + x['width'])}
        if len(body) < MIN_BYTES or len(body) - len(masked) < MIN_UNMASKED_BYTES or 2 * len(masked) > len(body):
            raise SystemExit(f'{wid}: mask/length gate failed')
        tgt = data[t_off + (s - t_va):t_off + (e - t_va)]
        if sha(tgt) != w['target_body_sha256']:
            raise SystemExit(f'{wid}: target digest mismatch')
        res = compare(body, tgt, rels)
        if not res['relocation_qualified'] or res['raw_equal_bytes'] != r['raw_equal_bytes']:
            raise SystemExit(f'{wid}: byte_progress.compare failed')
        if location_proof(data, text, loc_by_va, s, rels) != r['locations']:
            raise SystemExit(f'{wid}: Location gate failed')
        total += e - s
        raw += res['raw_equal_bytes']
    if total != summ['bytes'] or raw != summ['raw_equal_bytes']:
        raise SystemExit('aggregate totals mismatch')
    fresh = summarize(records, bodies)
    if any(summ.get(k) != v for k, v in fresh.items()):
        raise SystemExit('summary does not match the records')
    print(f'PASS: {len(windows)} windows, {total:,} B relocation-qualified '
          f'({raw:,} B raw-equal), 0 overlaps, rebuild={rebuild}')
    return len(windows), total, raw


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--generate', type=Path, help='target root holding cg<N>/ harness builds')
    ap.add_argument('--verify', action='store_true')
    ap.add_argument('--rebuild', action='store_true')
    ap.add_argument('--rebuild-root', type=Path, help='parent directory for the fresh --rebuild target dir')
    ap.add_argument('--finalize', type=Path, help='target root holding cg<N>/ builds of the current harness')
    a = ap.parse_args()
    if a.generate:
        generate(a.generate)
    elif a.finalize:
        finalize(a.finalize)
    else:
        verify(rebuild=a.rebuild, rebuild_root=a.rebuild_root)


if __name__ == '__main__':
    main()
