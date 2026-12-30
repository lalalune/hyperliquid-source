#!/usr/bin/env python3
"""RE-005 Wave-20 bucket "serde-json-a": node #115 serde_json/serde_core monomorphization census.

Generates and verifies complete-FDE, relocation-qualified byte windows between node #115
(`artifacts/node/115/hl-node`, SHA-256 a6e2897c...5301) and function sections compiled by
rustc 1.95.0 (opt-level=3, overflow-checks, lto="thin") from the independently authored
instantiation harness in `harness/` over unmodified crates.io serde_json 1.0.154
(features raw_value + unbounded_depth) and serde/serde_core 1.0.229.

  census.py --verify                 re-derive every window from bodies.bin + the target
  census.py --verify --rebuild       additionally rebuild harness/ (offline, locked) and
                                     require every recorded source body to be reproduced
  census.py --generate --deps DIR    (maintainer) regenerate windows.json/bodies.bin from a
                                     built harness deps dir, restricted to --worklist FDEs
"""
from __future__ import annotations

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
WINDOW_PREFIX = 'node115-w20-serde-json-a-'
OBJ_GLOB = '*hl_node115_w20_sja_bin*.rcgu.o'
HARNESS_CRATES = ('hl_node115_w20_sja_lib', 'hl_node115_w20_sja_bin')
WINDOWS_PATH = HERE / 'windows.json'
BODIES_PATH = HERE / 'bodies.bin'
FDE_TSV = ROOT / 'work/index/node-115-fde.tsv'
ALLOWED_RELOC_TYPES = (2, 4, 9, 41, 42)
MIN_UNMASKED = 16
WINDOW_KEYS = ['id', 'label', 'component', 'target', 'start', 'end', 'target_body_sha256', 'source',
               'source_kind', 'boundary_basis', 'evidence', 'relocations', 'dependency']
BOUNDARY_BASIS = ('Complete node115 .eh_frame .text FDE; complete function section of a rustc 1.95.0 '
                  'opt-level=3 overflow-checks lto=thin rebuild of unmodified crates.io serde_json 1.0.154 '
                  '(raw_value+unbounded_depth) / serde_core 1.0.229 generics instantiated by the '
                  'independently authored RE-005 Wave-20 harness; relocation-qualified (SHT_RELA kind/addend)')

sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections  # noqa: E402
from byte_progress import compare  # noqa: E402


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_licenses():
    out = {}
    for k, v in json.loads((HERE / 'licenses.json').read_text(encoding="utf-8")).items():
        name, ver = k.rsplit(' ', 1)
        out[name.replace('-', '_')] = (name, ver, v)
    return out


def classify_symbol(sym: str):
    """Return (crate, version, license) for an upstream serde_json/serde_core/serde symbol, else None."""
    if 'drop_in_place' in sym or any(c in sym for c in HARNESS_CRATES):
        return None
    m_lt = re.match(r'^_ZN\d+_\$LT\$(?:\$RF\$)?(?:mut\$u20\$)?([A-Za-z_][A-Za-z0-9_]*)', sym)
    if m_lt:
        first = m_lt.group(1)
    else:
        m_zn = re.match(r'^_ZN(\d+)([A-Za-z0-9_]+)', sym)
        if not m_zn:
            return None
        first = m_zn.group(2)[:int(m_zn.group(1))]
    if first in ('core', 'alloc', 'std'):
        # Upstream serde impl of a serde trait for a std type, e.g. <PhantomData<T> as serde_core::de::DeserializeSeed>.
        m_tr = re.search(r'\$u20\$as\$u20\$(serde_core|serde_json)\.\.', sym)
        first = m_tr.group(1) if m_tr else first
    if first not in ('serde_json', 'serde_core', 'serde'):
        return None
    lic = load_licenses()
    name, ver, license_ = lic[first]
    return name, ver, license_


def demangle_legacy(sym: str) -> str:
    s = re.sub(r'\.llvm\.\d+$', '', sym)
    m = re.match(r'^_ZN(.*)E$', s)
    if not m:
        return s
    body, parts = m.group(1), []
    while body:
        mm = re.match(r'^(\d+)', body)
        if not mm:
            break
        n = int(mm.group(1))
        parts.append(body[len(mm.group(1)):len(mm.group(1)) + n])
        body = body[len(mm.group(1)) + n:]
    if parts and re.fullmatch(r'h[0-9a-f]{16}', parts[-1]):
        parts = parts[:-1]
    out = '::'.join(parts)
    for a, b in (('$LT$', '<'), ('$GT$', '>'), ('$RF$', '&'), ('$u20$', ' '), ('$C$', ','), ('$u7b$', '{'),
                 ('$u7d$', '}'), ('$BP$', '*'), ('$u27$', "'"), ('$u5b$', '['), ('$u5d$', ']'), ('$LP$', '('), ('$RP$', ')'), ('..', '::')):
        out = out.replace(a, b)
    return out.lstrip('_').replace('::_<', '::<')


def object_functions(obj: bytes):
    """Yield (names, body, relocations) for each single-function executable section of an ELF .o."""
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
    shndx = None
    for s in shs:
        if s[1] == 18:
            shndx = struct.unpack_from(f'<{s[5] // 4}I', obj, s[4])
    rela = {s[7]: s for s in shs if s[1] == 4}
    sec_syms = {}
    for idx in range(sym_sh[5] // 24):
        st_name, st_info, _, st_shndx, st_value, st_size = struct.unpack_from('<IBBHQQ', obj, sym_sh[4] + idx * 24)
        if st_size == 0 or (st_info & 0xf) != 2:
            continue
        sec_i = shndx[idx] if st_shndx == 0xffff and shndx is not None else st_shndx
        if sec_i == 0 or sec_i >= e_shnum or st_value != 0 or st_size != shs[sec_i][5]:
            continue
        off = str_sh[4] + st_name
        sec_syms.setdefault(sec_i, []).append(obj[off:obj.index(b'\x00', off)].decode('utf-8', 'replace'))
    for sec_i, names in sec_syms.items():
        sh = shs[sec_i]
        if not sh[2] & 0x4:
            continue
        rels = []
        if sec_i in rela:
            r = rela[sec_i]
            for pos in range(r[4], r[4] + r[5], 24):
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
    loc_by_va = {}
    ro_va, ro_off, ro_end = rodata['address'], rodata['offset'], rodata['address'] + rodata['size']
    dr_va, dr_off, dr_end = drr['address'], drr['offset'], drr['address'] + drr['size']
    for pos in range(reladyn['offset'], reladyn['offset'] + reladyn['size'], 24):
        r_off, r_info, r_add = struct.unpack_from('<QQq', data, pos)
        if (r_info & 0xffffffff) != 8 or not (dr_va <= r_off <= dr_end - 24 and ro_va <= r_add < ro_end):
            continue
        flen, line, col = struct.unpack_from('<QII', data, dr_off + (r_off - dr_va) + 8)
        if 6 <= flen <= 220 and 1 <= line <= 50000 and 1 <= col <= 500 and r_add + flen <= ro_end:
            raw = data[ro_off + (r_add - ro_va):ro_off + (r_add - ro_va) + flen]
            if raw.endswith(b'.rs') and all(32 <= b < 127 for b in raw):
                loc_by_va[r_off] = f"{raw.decode('ascii')}:{line}"
    return data, text, loc_by_va


def load_fdes():
    if not FDE_TSV.is_file():
        from fde_extents import fde_extents
        _, fdes, _ = fde_extents((ROOT / TARGET).read_bytes())
        return {f['start']: f['end'] for f in fdes if f['section'] == '.text'}
    out = {}
    for line in FDE_TSV.read_text(encoding="utf-8").splitlines()[1:]:
        p = line.split('\t')
        if len(p) >= 4 and p[3] == '.text':
            out[int(p[0], 16)] = int(p[1], 16)
    return out


def load_registry_intervals():
    bw = json.loads((ROOT / 'research/byte-windows.json').read_text(encoding="utf-8"))
    iv = sorted((w['start'], w['end']) for w in bw['windows']
                if w.get('target') == 'node115' and not w['id'].startswith(WINDOW_PREFIX))
    return iv


def overlaps(iv, s, e):
    i = bisect.bisect_right(iv, (s, float('inf')))
    return (i > 0 and iv[i - 1][1] > s) or (i < len(iv) and iv[i][0] < e)


def locations(data, text, loc_by_va, start, rels):
    """Panic Location records referenced by PC32 relocations; None if any is first-party."""
    out = []
    for r in rels:
        if r['kind'] != 2:
            continue
        disp = struct.unpack_from('<i', data, text['offset'] + start - text['address'] + r['offset'])[0]
        loc = loc_by_va.get(start + r['offset'] + disp - r['addend'])
        if loc is None:
            continue
        if '/home/ubuntu/hl/' in loc and 'z_vendor/' not in loc:
            return None
        out.append(loc)
    return sorted(set(out))


def templates_from(deps: Path):
    objs = sorted(deps.glob(OBJ_GLOB))
    if not objs:
        raise SystemExit(f'No {OBJ_GLOB} objects in {deps}')
    tpls = {}
    for p in objs:
        for names, body, rels in object_functions(p.read_bytes()):
            sym = next((n for n in names if classify_symbol(n)), None)
            if sym is None or any(t not in ALLOWED_RELOC_TYPES for _, t, _ in rels):
                continue
            rr = sorted(({'offset': o, 'width': 4, 'kind': t, 'addend': a} for o, t, a in rels),
                        key=lambda r: (r['offset'], r['kind'], r['addend']))
            if len(body) - 4 * len(rr) < MIN_UNMASKED:
                continue
            key = (body, tuple((r['offset'], r['kind'], r['addend']) for r in rr))
            tpls.setdefault(key, {'symbol': re.sub(r'\.llvm\.\d+$', '', sym), 'body': body, 'relocations': rr})
    return tpls


def generate(deps: Path, worklist: Path):
    data, text, loc_by_va = load_target()
    t_va, t_off = text['address'], text['offset']
    fdes = load_fdes()
    occupied = load_registry_intervals()
    wl = json.loads(worklist.read_text(encoding="utf-8"))
    if wl.get('target_sha256') != TARGET_SHA256:
        raise SystemExit('Work list bound to another target')
    by_len = {}
    for f in wl['fdes']:
        s, e = int(f['start'], 16), int(f['end'], 16)
        if fdes.get(s) != e or overlaps(occupied, s, e):
            continue
        by_len.setdefault(e - s, []).append(s)
    matched, rejected = {}, 0
    for tpl in templates_from(deps).values():
        body = tpl['body']
        for s in by_len.get(len(body), ()):
            if s in matched:
                continue
            tgt = data[t_off + s - t_va:t_off + s - t_va + len(body)]
            try:
                res = compare(body, tgt, tpl['relocations'])
            except SystemExit:
                continue
            if not res['relocation_qualified']:
                continue
            locs = locations(data, text, loc_by_va, s, tpl['relocations'])
            if locs is None:
                rejected += 1
                continue
            matched[s] = (tpl, res, locs, sha(tgt))
    bodies, index, windows, records = bytearray(), {}, [], []
    for s in sorted(matched):
        tpl, res, locs, tsha = matched[s]
        e = s + len(tpl['body'])
        bsha = sha(tpl['body'])
        if bsha not in index:
            index[bsha] = len(bodies)
            bodies.extend(tpl['body'])
        crate, ver, lic = classify_symbol(tpl['symbol'])
        i = len(records)
        records.append({
            'start': s, 'end': e, 'source_offset': index[bsha], 'source_body_sha256': bsha,
            'symbol': tpl['symbol'], 'crate': crate, 'crate_version': ver, 'license': lic,
            'raw_equal_bytes': res['raw_equal_bytes'], 'relocation_bytes': res['relocation_bytes'],
            'non_relocation_diffs': len(res['non_relocation_difference_offsets']),
            'locations': locs, 'relocations': tpl['relocations'],
        })
        windows.append({
            'id': f'{WINDOW_PREFIX}{s:x}',
            'label': f'{crate} {ver}: {demangle_legacy(tpl["symbol"])} [serde_json 1.0.154 raw_value+unbounded_depth monomorph]',
            'component': 'foundation',
            'target': 'node115',
            'start': s,
            'end': e,
            'target_body_sha256': tsha,
            'source': {'path': f'{REL_HERE}/bodies.bin', 'encoding': 'binary', 'offset': index[bsha],
                       'body_sha256': bsha},
            'source_kind': 'published-crate rebuild',
            'boundary_basis': BOUNDARY_BASIS,
            'evidence': f'{REL_HERE}/windows.json',
            'relocations': {'path': f'{REL_HERE}/windows.json', 'pointer': ['records', i, 'relocations']},
            'dependency': 'vendored-crates',
        })
    doc = {
        'schema_version': 1,
        'work_item': 'RE-005',
        'bucket': 'serde-json-a',
        'target_binary': {'path': TARGET, 'sha256': TARGET_SHA256},
        'compiler': 'rustc 1.95.0 (59807616e 2026-04-14), LLVM 22.1.2; release opt-level=3, overflow-checks=true, '
                    'lto="thin", RUSTFLAGS="-C save-temps", --target x86_64-unknown-linux-gnu --offline --locked',
        'crates': {'serde_json': '1.0.154 (features raw_value, unbounded_depth)', 'serde': '1.0.229',
                   'serde_core': '1.0.229', 'tikv-jemallocator': '=0.6.0'},
        'bodies_sha256': sha(bytes(bodies)),
        'bodies_size': len(bodies),
        'unique_bodies': len(index),
        'rejected_first_party_location': rejected,
        'summary': summarize(windows, records),
        'windows': windows,
        'records': records,
    }
    BODIES_PATH.write_bytes(bytes(bodies))
    WINDOWS_PATH.write_text(json.dumps(doc, indent=1) + '\n', encoding="utf-8")
    print(f'GENERATED {len(windows)} windows / {doc["summary"]["bytes"]:,} B, '
          f'{len(index)} unique bodies ({len(bodies):,} B), rejected_fp_loc={rejected}')


def summarize(windows, records):
    by_crate, by_fam = Counter(), Counter()
    by_crate_b, by_fam_b = Counter(), Counter()
    for r in records:
        n = r['end'] - r['start']
        fam = re.sub(r'::h[0-9a-f]{16}$', '', demangle_legacy(r['symbol']))
        by_crate[r['crate']] += 1
        by_crate_b[r['crate']] += n
        by_fam[fam] += 1
        by_fam_b[fam] += n
    return {
        'windows': len(windows),
        'bytes': sum(r['end'] - r['start'] for r in records),
        'raw_equal_bytes': sum(r['raw_equal_bytes'] for r in records),
        'raw_equal_windows': sum(1 for r in records if r['raw_equal_bytes'] == r['end'] - r['start']),
        'relocation_bytes': sum(r['relocation_bytes'] for r in records),
        'location_proven_windows': sum(1 for r in records if r['locations']),
        'by_crate': {k: {'windows': by_crate[k], 'bytes': by_crate_b[k]} for k in sorted(by_crate)},
        'by_family': {k: {'windows': by_fam[k], 'bytes': by_fam_b[k]}
                      for k in sorted(by_fam, key=lambda k: -by_fam_b[k])},
    }


def rebuild(target_dir: Path) -> Path:
    env = dict(os.environ)
    env['RUSTFLAGS'] = '-C save-temps'
    env['CARGO_TARGET_DIR'] = str(target_dir)
    env.setdefault('CARGO_BUILD_JOBS', '2')
    subprocess.run(['cargo', '+1.95.0', 'build', '--manifest-path', str(HERE / 'harness/Cargo.toml'),
                    '--release', '--target', 'x86_64-unknown-linux-gnu', '--offline', '--locked'],
                   env=env, check=True)
    return target_dir / 'x86_64-unknown-linux-gnu/release/deps'


def verify(do_rebuild=False, quiet=False):
    data, text, loc_by_va = load_target()
    t_va, t_off = text['address'], text['offset']
    fdes = load_fdes()
    occupied = load_registry_intervals()
    doc = json.loads(WINDOWS_PATH.read_text(encoding="utf-8"))
    bodies = BODIES_PATH.read_bytes()
    assert doc['target_binary']['sha256'] == TARGET_SHA256, 'windows.json bound to another target'
    assert sha(bodies) == doc['bodies_sha256'] and len(bodies) == doc['bodies_size'], 'bodies.bin digest/size'
    windows, records = doc['windows'], doc['records']
    assert len(windows) == len(records) == doc['summary']['windows'], 'window/record count mismatch'
    seen, prev_end = set(), -1
    for i, (w, r) in enumerate(zip(windows, records)):
        wid = w['id']
        assert list(w.keys()) == WINDOW_KEYS, f'{wid}: window keys differ from byte-windows schema'
        assert wid == f'{WINDOW_PREFIX}{w["start"]:x}' and wid not in seen, f'{wid}: bad/duplicate id'
        seen.add(wid)
        s, e = w['start'], w['end']
        assert type(s) is int and type(e) is int and s < e, f'{wid}: bounds'
        assert fdes.get(s) == e, f'{wid}: not a complete .eh_frame .text FDE'
        assert s >= prev_end, f'{wid}: overlaps previous window'
        prev_end = e
        assert not overlaps(occupied, s, e), f'{wid}: overlaps research/byte-windows.json'
        assert w['target'] == 'node115' and w['component'] == 'foundation', f'{wid}: owner'
        assert w['dependency'] == 'vendored-crates' and w['source_kind'] == 'published-crate rebuild', wid
        assert w['evidence'] == f'{REL_HERE}/windows.json', wid
        assert w['relocations'] == {'path': f'{REL_HERE}/windows.json', 'pointer': ['records', i, 'relocations']}
        assert r['start'] == s and r['end'] == e, f'{wid}: record owner'
        src = w['source']
        assert src['path'] == f'{REL_HERE}/bodies.bin' and src['encoding'] == 'binary', wid
        assert src['offset'] == r['source_offset'] and src['body_sha256'] == r['source_body_sha256'], wid
        body = bodies[src['offset']:src['offset'] + e - s]
        assert len(body) == e - s and sha(body) == src['body_sha256'], f'{wid}: source body digest'
        tgt = data[t_off + s - t_va:t_off + e - t_va]
        assert sha(tgt) == w['target_body_sha256'], f'{wid}: target digest'
        assert classify_symbol(r['symbol']) == (r['crate'], r['crate_version'], r['license']), f'{wid}: attribution'
        res = compare(body, tgt, r['relocations'])
        assert res['relocation_qualified'] and not res['non_relocation_difference_offsets'], f'{wid}: compare'
        assert res['raw_equal_bytes'] == r['raw_equal_bytes'] and r['non_relocation_diffs'] == 0, f'{wid}: metrics'
        locs = locations(data, text, loc_by_va, s, r['relocations'])
        assert locs is not None and locs == r['locations'], f'{wid}: first-party Location leakage'
    assert doc['summary'] == summarize(windows, records), 'summary mismatch'
    # Corruption control: flipping one non-relocation byte of the first window must fail compare.
    w0, r0 = windows[0], records[0]
    masked = {r['offset'] + k for r in r0['relocations'] for k in range(4)}
    body0 = bytearray(bodies[w0['source']['offset']:w0['source']['offset'] + w0['end'] - w0['start']])
    pos = next(k for k in range(len(body0)) if k not in masked)
    body0[pos] ^= 0xff
    tgt0 = data[t_off + w0['start'] - t_va:t_off + w0['end'] - t_va]
    assert not compare(bytes(body0), tgt0, r0['relocations'])['relocation_qualified'], 'corruption control'
    if do_rebuild:
        reuse = os.environ.get('SJA_REUSE_TARGET_DIR')
        if reuse:
            tpls = templates_from(rebuild(Path(reuse)))
        else:
            with tempfile.TemporaryDirectory(prefix='w20-sja-') as td:
                tpls = templates_from(rebuild(Path(td)))
        rebuilt = {sha(t['body']) for t in tpls.values()}
        missing = {r['source_body_sha256'] for r in records} - rebuilt
        assert not missing, f'rebuild did not reproduce {len(missing)} source bodies'
    sm = doc['summary']
    if not quiet:
        print(f'VERIFIED {sm["windows"]} windows / {sm["bytes"]:,} B '
              f'({sm["raw_equal_bytes"]:,} B raw-equal, {sm["raw_equal_windows"]} raw-equal windows), '
              f'0 non-relocation diffs, 0 overlaps, corruption control rejected'
              + (', rebuild reproduced all source bodies' if do_rebuild else ''))
    return doc


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--verify', action='store_true')
    ap.add_argument('--rebuild', action='store_true')
    ap.add_argument('--generate', action='store_true')
    ap.add_argument('--deps', type=Path)
    ap.add_argument('--worklist', type=Path, default=ROOT / 'work/wave20/serde-json-a.json')
    a = ap.parse_args()
    if a.generate:
        generate(a.deps, a.worklist)
    if a.verify or not a.generate:
        verify(a.rebuild)


if __name__ == '__main__':
    main()
