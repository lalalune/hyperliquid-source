#!/usr/bin/env python3
"""RE-005 Wave-20 rmp-serde-a census for node #115.

Generates and verifies complete-FDE byte windows whose bodies are rustc 1.95.0
workspace ThinLTO rebuilds of unmodified crates.io rmp-serde 1.3.0 / serde_core
1.0.229 generic code (mainly `<&mut rmp_serde::Serializer<W, C> as
serde::Serializer>::collect_seq`) monomorphized over harness-local layout
stand-ins.

  python3 census.py --generate [--deps DIR]   # rebuild packet outputs from a harness build
  python3 census.py --verify [--rebuild]      # re-derive every window, fail on any mismatch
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
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402
from byte_progress import compare  # noqa: E402

TARGET = 'artifacts/node/115/hl-node'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
WINDOW_PREFIX = 'node115-w20-rmp-serde-a-'
REL_PACKET = HERE.relative_to(ROOT).as_posix()
BIN_CRATES = ('hl_w20_rsa_bin', 'hl_w20_rsa_psbin', 'hl_w20_rsa_vecbin', 'hl_w20_rsa_ps2bin')
HARNESS_CRATE_PREFIXES = ('hl_w20_rsa_',)
ALLOWED_RELOC = {2: 4, 4: 4, 9: 4, 41: 4, 42: 4}
MIN_BYTES = 64
WINDOW_KEYS = {'id', 'label', 'component', 'dependency', 'target', 'start', 'end', 'target_body_sha256',
               'source', 'source_kind', 'boundary_basis', 'evidence', 'relocations'}
# Defining-symbol owner -> (crate, version, license). Only these upstream crates are credited.
CRATES = {
    'rmp_serde': ('rmp-serde', '1.3.0', 'MIT'),
    'serde_core': ('serde_core', '1.0.229', 'MIT OR Apache-2.0'),
    'rmp': ('rmp', '0.8.14', 'MIT'),
}
BOUNDARY_BASIS = ('Complete .eh_frame .text FDE matched to rustc 1.95.0 workspace ThinLTO rebuild of unmodified '
                  'crates.io rmp-serde 1.3.0/serde_core 1.0.229 generic code monomorphized over harness-local '
                  'layout stand-ins (Wave-20 rmp-serde-a), PIE .data.rel.ro Location gate')


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------- target ELF

def load_target():
    data = (ROOT / TARGET).read_bytes()
    if sha(data) != TARGET_SHA256:
        raise SystemExit('Target binary SHA-256 mismatch')
    secs = sections(data)
    text = next(s for s in secs if s['name'] == '.text')
    rodata = next(s for s in secs if s['name'] == '.rodata')
    drr = next(s for s in secs if s['name'] == '.data.rel.ro')
    rela = next(s for s in secs if s['name'] == '.rela.dyn')
    rel_map = {}
    for pos in range(rela['offset'], rela['offset'] + rela['size'], 24):
        r_off, r_info, r_add = struct.unpack_from('<QQq', data, pos)
        if (r_info & 0xffffffff) == 8:
            rel_map[r_off] = r_add
    ro_va, ro_off, ro_end = rodata['address'], rodata['offset'], rodata['address'] + rodata['size']
    dr_va, dr_off, dr_end = drr['address'], drr['offset'], drr['address'] + drr['size']
    loc_by_va = {}
    for off_va, ptr in rel_map.items():
        if dr_va <= off_va <= dr_end - 24 and ro_va <= ptr < ro_end:
            flen, line, col = struct.unpack_from('<QII', data, dr_off + (off_va - dr_va) + 8)
            if 6 <= flen <= 220 and 1 <= line <= 50000 and 1 <= col <= 500 and ptr + flen <= ro_end:
                raw = data[ro_off + (ptr - ro_va):ro_off + (ptr - ro_va) + flen]
                if raw.endswith(b'.rs') and all(32 <= b < 127 for b in raw):
                    loc_by_va[off_va] = f"{raw.decode('ascii')}:{line}"
    _, fdes, _ = fde_extents(data)
    fde_by_start = {f['start']: f['end'] for f in fdes if f['section'] == '.text'}
    return data, text, loc_by_va, fde_by_start


def tsv_fde_extents():
    out = {}
    p = ROOT / 'work/index/node-115-fde.tsv'
    if not p.is_file():
        return None
    for line in p.read_text(encoding="utf-8").splitlines():
        f = line.split('\t')
        if f and f[0].startswith('0x') and len(f) > 3 and f[3] == '.text':
            out[int(f[0], 16)] = int(f[1], 16)
    return out


def target_body(data, text, s, e):
    off = text['offset'] + (s - text['address'])
    return data[off:off + (e - s)]


def is_first_party_location(loc: str) -> bool:
    return '/home/ubuntu/hl/' in loc and 'z_vendor/' not in loc


def location_gate(data, text, loc_by_va, start, relocations):
    """Resolve PC32 fields to target VAs; reject first-party Location references."""
    locs = []
    for r in relocations:
        if r['kind'] == 2:
            off = text['offset'] + (start - text['address']) + r['offset']
            disp = struct.unpack_from('<i', data, off)[0]
            va = start + r['offset'] + disp - r['addend']
            loc = loc_by_va.get(va)
            if loc is not None:
                if is_first_party_location(loc):
                    return None
                locs.append(loc)
    return sorted(set(locs))


def occupied_intervals():
    bw = json.loads((ROOT / 'research/byte-windows.json').read_text(encoding="utf-8"))
    iv = sorted((w['start'], w['end']) for w in bw['windows']
                if w.get('target') == 'node115' and not w['id'].startswith(WINDOW_PREFIX))
    return iv


def overlaps(iv, s, e):
    i = bisect.bisect_right(iv, (s, float('inf')))
    if i > 0 and iv[i - 1][1] > s:
        return True
    return i < len(iv) and iv[i][0] < e


# ------------------------------------------------------------ object parsing

def object_functions(obj: bytes):
    """Yield (names, body, relocations[(offset, type, addend)]) for one-function sections."""
    if obj[:4] != b'\x7fELF':
        return
    e_shoff = struct.unpack_from('<Q', obj, 40)[0]
    e_shentsize, e_shnum, _ = struct.unpack_from('<HHH', obj, 58)
    sh0 = struct.unpack_from('<IIQQQQIIQQ', obj, e_shoff)
    if e_shnum == 0:
        e_shnum = sh0[5]
    shs = [struct.unpack_from('<IIQQQQIIQQ', obj, e_shoff + i * e_shentsize) for i in range(e_shnum)]
    sym_sh = next(s for s in shs if s[1] == 2)
    str_sh = shs[sym_sh[6]]
    shndx = None
    for s in shs:
        if s[1] == 18:
            shndx = struct.unpack_from(f'<{s[5] // 4}I', obj, s[4])
    rela_by_sec = {s[7]: s for s in shs if s[1] == 4}
    sec_syms = {}
    for idx in range(sym_sh[5] // 24):
        st_name, st_info, _, st_shndx, st_value, st_size = struct.unpack_from('<IBBHQQ', obj, sym_sh[4] + idx * 24)
        if st_size == 0 or (st_info & 0xf) != 2:
            continue
        sec = shndx[idx] if st_shndx == 0xffff and shndx is not None else st_shndx
        if sec == 0 or sec >= e_shnum or st_value != 0 or st_size != shs[sec][5]:
            continue
        o = str_sh[4] + st_name
        sec_syms.setdefault(sec, []).append(obj[o:obj.index(b'\x00', o)].decode('utf-8', 'replace'))
    for sec, names in sec_syms.items():
        sh = shs[sec]
        if not sh[2] & 0x4:
            continue
        rels = []
        rsh = rela_by_sec.get(sec)
        if rsh is not None:
            for pos in range(rsh[4], rsh[4] + rsh[5], 24):
                r_off, r_info, r_add = struct.unpack_from('<QQq', obj, pos)
                rels.append((r_off, r_info & 0xffffffff, r_add))
        yield sorted(names), obj[sh[4]:sh[4] + sh[5]], rels


def owner_crate(sym: str):
    m = re.match(r'^_ZN\d+_\$LT\$(?:\$RF\$mut\$u20\$|\$RF\$)?([A-Za-z0-9_]+)\.\.', sym)
    if m:
        first = m.group(1)
    else:
        m = re.match(r'^_ZN(\d+)([A-Za-z0-9_]+)', sym)
        if not m:
            return None
        first = m.group(2)[:int(m.group(1))]
    if first.startswith(HARNESS_CRATE_PREFIXES):
        return None
    return first if first in CRATES else None


def latest_objects(deps: Path):
    objs = []
    for crate in BIN_CRATES:
        exes = [p for p in deps.glob(f'{crate}-*') if p.is_file() and '.' not in p.name and os.access(p, os.X_OK)]
        if not exes:
            raise SystemExit(f'No linked {crate} executable in {deps}')
        exe = max(exes, key=lambda p: p.stat().st_mtime)
        objs += sorted(p for p in deps.glob(f'{exe.name}.*.o') if p.name.endswith('.o'))
    return objs


def templates_from_deps(deps: Path):
    tpls = {}
    for p in latest_objects(deps):
        for names, body, rels in object_functions(p.read_bytes()):
            sym = next((n for n in names if owner_crate(n)), None)
            if sym is None or 'drop_in_place' in sym or len(body) < MIN_BYTES:
                continue
            rd = []
            ok = True
            for off, typ, add in rels:
                if typ not in ALLOWED_RELOC:
                    ok = False
                    break
                rd.append({'offset': off, 'width': 4, 'kind': typ, 'addend': add})
            if not ok:
                continue
            rd.sort(key=lambda r: (r['offset'], r['kind'], r['addend']))
            key = (body, tuple((r['offset'], r['kind'], r['addend']) for r in rd))
            if key not in tpls:
                tpls[key] = {'symbol': re.sub(r'\.llvm\.\d+$', '', sym), 'crate': owner_crate(sym),
                             'body': body, 'relocations': rd, 'origin': p.name.split('-')[0]}
    return list(tpls.values())


# ---------------------------------------------------------------- build

def build_harness(target_dir: Path) -> Path:
    env = dict(os.environ)
    env['RUSTFLAGS'] = '-C save-temps'
    env['CARGO_TARGET_DIR'] = str(target_dir)
    env['CARGO_BUILD_JOBS'] = env.get('CARGO_BUILD_JOBS', '2')
    subprocess.run(['cargo', '+1.95.0', 'build', '--manifest-path', str(HERE / 'harness/Cargo.toml'),
                    '--release', '--offline', '--locked'], env=env, check=True)
    return target_dir / 'release/deps'


# ---------------------------------------------------------------- generate

def generate(deps: Path):
    data, text, loc_by_va, fde_by_start = load_target()
    tsv = tsv_fde_extents()
    occ = occupied_intervals()
    by_len = {}
    for s, e in fde_by_start.items():
        if e - s >= MIN_BYTES and not overlaps(occ, s, e) and (tsv is None or tsv.get(s) == e):
            by_len.setdefault(e - s, []).append(s)
    tpls = templates_from_deps(deps)
    matched = {}
    rejected_loc = 0
    for tpl in tpls:
        body = tpl['body']
        masked = {o for r in tpl['relocations'] for o in range(r['offset'], r['offset'] + 4)}
        probe = [i for i in range(len(body)) if i not in masked][::17]
        for s in by_len.get(len(body), []):
            if s in matched:
                continue
            tgt = target_body(data, text, s, s + len(body))
            if any(tgt[i] != body[i] for i in probe):
                continue
            res = compare(body, tgt, tpl['relocations'])
            if not res['relocation_qualified']:
                continue
            locs = location_gate(data, text, loc_by_va, s, tpl['relocations'])
            if locs is None:
                rejected_loc += 1
                continue
            matched[s] = (tpl, res, locs, sha(tgt))
    bodies = bytearray()
    index = {}
    windows, records = [], []
    for i, s in enumerate(sorted(matched)):
        tpl, res, locs, tsha = matched[s]
        body = tpl['body']
        bsha = sha(body)
        if bsha not in index:
            index[bsha] = len(bodies)
            bodies += body
        off = index[bsha]
        e = s + len(body)
        name, ver, lic = CRATES[tpl['crate']]
        windows.append({
            'id': f'{WINDOW_PREFIX}{s:x}',
            'label': f'{name} ({ver}) {tpl["symbol"]}',
            'component': 'foundation',
            'dependency': 'vendored-crates',
            'target': 'node115',
            'start': s,
            'end': e,
            'target_body_sha256': tsha,
            'source': {'path': f'{REL_PACKET}/bodies.bin', 'encoding': 'binary', 'offset': off,
                       'body_sha256': bsha},
            'source_kind': 'published-crate rebuild',
            'boundary_basis': BOUNDARY_BASIS,
            'evidence': f'{REL_PACKET}/windows.json',
            'relocations': {'path': f'{REL_PACKET}/windows.json', 'pointer': ['records', i, 'relocations']},
        })
        records.append({'start': s, 'end': e, 'source_offset': off, 'source_body_sha256': bsha,
                        'source_symbol': tpl['symbol'], 'crate': name, 'crate_version': ver, 'license': lic,
                        'harness_bin': tpl['origin'], 'raw_equal_bytes': res['raw_equal_bytes'],
                        'relocation_bytes': res['relocation_bytes'], 'locations': locs,
                        'relocations': tpl['relocations']})
    total = sum(w['end'] - w['start'] for w in windows)
    raw = sum(r['raw_equal_bytes'] for r in records)
    by_sym = Counter()
    by_sym_b = Counter()
    for r in records:
        k = re.sub(r'17h[0-9a-f]{16}E$', '', r['source_symbol'])
        by_sym[k] += 1
        by_sym_b[k] += r['end'] - r['start']
    doc = {
        'schema_version': 1,
        'work_item': HERE.name,
        'target_binary': {'path': TARGET, 'sha256': TARGET_SHA256},
        'compiler': 'rustc 1.95.0 (59807616e 2026-04-14), opt-level=3, overflow-checks=true, lto=thin, '
                    'tikv-jemallocator =0.6.0, RUSTFLAGS=-C save-temps, --offline --locked',
        'window_prefix': WINDOW_PREFIX,
        'bodies_sha256': sha(bytes(bodies)),
        'bodies_size': len(bodies),
        'unique_bodies': len(index),
        'summary': {'windows': len(windows), 'bytes': total, 'raw_equal_bytes': raw,
                    'non_relocation_differences': 0, 'rejected_first_party_location': rejected_loc,
                    'location_proven_windows': sum(1 for r in records if r['locations']),
                    'by_symbol': {k: {'windows': by_sym[k], 'bytes': by_sym_b[k]} for k in sorted(by_sym)},
                    'by_harness_bin': dict(Counter(r['harness_bin'] for r in records))},
        'windows': windows,
        'records': records,
    }
    (HERE / 'bodies.bin').write_bytes(bytes(bodies))
    (HERE / 'windows.json').write_text(json.dumps(doc, indent=1) + '\n', encoding="utf-8")
    print(f'GENERATED {len(windows)} windows / {total} B ({raw} raw-equal), {len(index)} bodies '
          f'({len(bodies)} B), rejected_first_party_location={rejected_loc}')


# ---------------------------------------------------------------- verify

def verify(rebuild=False, doc=None, bodies=None):
    data, text, loc_by_va, fde_by_start = load_target()
    tsv = tsv_fde_extents()
    doc = doc if doc is not None else json.loads((HERE / 'windows.json').read_text(encoding="utf-8"))
    bodies = bodies if bodies is not None else (HERE / 'bodies.bin').read_bytes()
    req = lambda c, m: (_ for _ in ()).throw(SystemExit('VERIFY FAIL: ' + m)) if not c else None  # noqa: E731
    req(sha(bodies) == doc['bodies_sha256'] and len(bodies) == doc['bodies_size'], 'bodies.bin digest/size')
    req(len(doc['windows']) == len(doc['records']) == doc['summary']['windows'], 'window/record counts')
    occ = occupied_intervals()
    prev_end = -1
    seen = set()
    total = raw = 0
    for i, (w, r) in enumerate(zip(doc['windows'], doc['records'])):
        s, e = w['start'], w['end']
        req(w['id'] == f'{WINDOW_PREFIX}{s:x}' and w['id'] not in seen, f'id {w["id"]}')
        seen.add(w['id'])
        req(set(w.keys()) == WINDOW_KEYS, f'keys {w["id"]}')
        req(type(s) is int and type(e) is int and s >= prev_end, f'order/overlap {w["id"]}')
        prev_end = e
        req(fde_by_start.get(s) == e, f'not a complete .eh_frame FDE {w["id"]}')
        req(tsv is None or tsv.get(s) == e, f'not a work/index FDE extent {w["id"]}')
        req(not overlaps(occ, s, e), f'overlaps research/byte-windows.json {w["id"]}')
        req(w['target'] == 'node115' and w['component'] == 'foundation' and w['dependency'] == 'vendored-crates',
            f'attribution {w["id"]}')
        req(w['relocations'] == {'path': f'{REL_PACKET}/windows.json', 'pointer': ['records', i, 'relocations']},
            f'relocation pointer {w["id"]}')
        req(r['start'] == s and r['end'] == e and r['source_offset'] == w['source']['offset']
            and r['source_body_sha256'] == w['source']['body_sha256'], f'record ownership {w["id"]}')
        body = bodies[w['source']['offset']:w['source']['offset'] + (e - s)]
        req(len(body) == e - s and sha(body) == w['source']['body_sha256'], f'source body {w["id"]}')
        tgt = target_body(data, text, s, e)
        req(sha(tgt) == w['target_body_sha256'], f'target digest {w["id"]}')
        res = compare(body, tgt, r['relocations'])
        req(res['relocation_qualified'] and not res['non_relocation_difference_offsets'], f'compare {w["id"]}')
        req(res['raw_equal_bytes'] == r['raw_equal_bytes'], f'raw-equal count {w["id"]}')
        req(location_gate(data, text, loc_by_va, s, r['relocations']) == r['locations'], f'location gate {w["id"]}')
        req(owner_crate(r['source_symbol']) is not None, f'non-upstream symbol {w["id"]}')
        total += e - s
        raw += res['raw_equal_bytes']
    req(total == doc['summary']['bytes'] and raw == doc['summary']['raw_equal_bytes'], 'summary totals')
    if rebuild:
        with tempfile.TemporaryDirectory(prefix='hl-w20-rsa-') as td:
            deps = build_harness(Path(td))
            rebuilt = {sha(t['body']) for t in templates_from_deps(deps)}
        missing = {r['source_body_sha256'] for r in doc['records']} - rebuilt
        req(not missing, f'{len(missing)} bodies not reproduced by rebuild')
    print(f'VERIFY OK: {len(doc["windows"])} windows / {total} B ({raw} raw-equal), '
          f'{doc["unique_bodies"]} unique bodies' + (' + rebuild reproduced all bodies' if rebuild else ''))
    return total, raw


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--generate', action='store_true')
    ap.add_argument('--deps', type=Path, default=ROOT / 'work/target/w20-rmp-serde-a/release/deps')
    ap.add_argument('--verify', action='store_true')
    ap.add_argument('--rebuild', action='store_true')
    a = ap.parse_args()
    if a.generate:
        generate(a.deps)
    if a.verify or not a.generate:
        verify(rebuild=a.rebuild)


if __name__ == '__main__':
    main()
