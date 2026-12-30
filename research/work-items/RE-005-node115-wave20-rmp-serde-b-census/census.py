#!/usr/bin/env python3
"""Wave-20 `rmp-serde-b` bucket census for node #115 (RE-005).

Generate (``--generate DEPS_B DEPS_C``) or verify (``--verify [--rebuild]``) complete
``.eh_frame`` ``.text`` FDE windows of Linux x86-64 node #115 (middle band
``0x2c00000..0x4400000``) that byte-match functions compiled from the independently
authored harnesses in ``harness/`` (this work item) and ``harness_c/`` (verbatim copy of the
sibling RE-005 ``rmp-serde-c`` harness), i.e. unmodified crates.io ``rmp-serde 1.3.0`` /
``serde_core 1.0.229`` generics driven by stand-in container/element types, under rustc
1.95.0, opt-level=3, overflow-checks, ThinLTO, ``tikv-jemallocator =0.6.0``.

Every window is relocation-qualified with ``tools/byte_progress.compare`` (SHT_RELA
kind/addend fields only; zero non-relocation differences, no normalization).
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
REL_HERE = HERE.relative_to(ROOT).as_posix()
TARGET = 'artifacts/node/115/hl-node'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
WINDOW_PREFIX = 'node115-w20-rmp-serde-b-'
BUCKET_FILE = HERE / 'bucket_fdes.json'
BAND_START = 0x2c00000
BAND_END = 0x4400000
MIN_BYTES = 64
MIN_UNMASKED_BYTES = 48
# (harness directory, crate-name base, bin crate name). Order = precedence for duplicate matches.
HARNESSES = (('harness', 'hl_node115_w20_rmpb', 'hl_node115_w20_rmpb_bin'),
             ('harness_c', 'hl_node115_w20c', 'hl_node115_w20c_bin'))


def post_lto_objects(deps: Path, base: str, bin_name: str):
    """Objects of the final bin link: bin-prefixed `*.rcgu.o` plus every ThinLTO backend output
    (`*.rcgu.o.rcgu.o`, whose save-temps name may be truncated) of the harness crates.
    Pre-link rlib member objects (single `.rcgu.o`, no bin prefix) are excluded."""
    out = []
    for o in sorted(deps.glob(f'*{base}*.rcgu.o')):
        if bin_name in o.name or o.name.endswith('.rcgu.o.rcgu.o'):
            out.append(o)
    return out
TOOLCHAIN = 'rustc 1.95.0 (59807616e 2026-04-14)'
PROFILE = ('workspace rlib+bin, opt-level=3, overflow-checks=true, lto="thin" (default 16 CGUs), '
           'tikv-jemallocator =0.6.0, RUSTFLAGS="-C save-temps", --offline --locked')
BOUNDARY_BASIS = ('Complete .eh_frame .text FDE matched to rustc 1.95.0 workspace ThinLTO Wave-20 '
                  'rmp-serde-b harness (unmodified crates.io rmp-serde 1.3.0 / serde_core 1.0.229 '
                  'generics over stand-in container/element types) with PIE .data.rel.ro Location gate')

sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402
from byte_progress import compare  # noqa: E402

# Upstream crates whose generic code the matched bodies belong to.
CRATES = {
    'rmp_serde': ('rmp-serde', '1.3.0', 'MIT'),
    'serde_core': ('serde_core', '1.0.229', 'MIT OR Apache-2.0'),
    'rmp': ('rmp', '0.8.14', 'MIT'),
}


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def demangle_owner(sym: str):
    """Return the defining upstream crate ident of a legacy-mangled symbol, or None."""
    sym = re.sub(r'\.llvm\.\d+$', '', sym)
    if sym.startswith('.text.'):
        sym = sym[6:]
    m = re.match(r'^_ZN\d+_\$LT\$(?:\$RF\$mut\$u20\$)?([A-Za-z0-9_]+)\.\.', sym)
    if m:
        return m.group(1)
    m = re.match(r'^_ZN(\d+)([A-Za-z0-9_]+)', sym)
    if m:
        return m.group(2)[:int(m.group(1))]
    return None


def classify_symbol(sym: str):
    """Map a compiled harness symbol to (crate, version, license, short label) or None."""
    if 'drop_in_place' in sym:
        return None
    owner = demangle_owner(sym)
    if owner not in CRATES:
        return None
    name = re.sub(r'17h[0-9a-f]{16}E.*$', '', sym)
    if '11collect_seq' in name:
        short = '<&mut rmp_serde::encode::Serializer<W,C> as serde::Serializer>::collect_seq'
    elif '24serialize_newtype_struct' in name:
        short = '<&mut rmp_serde::encode::Serializer<W,C> as serde::Serializer>::serialize_newtype_struct'
    elif '12SerializeMap15serialize_entry' in name:
        short = 'serde_core::ser::SerializeMap::serialize_entry (rmp_serde MaybeUnknownLengthCompound)'
    else:
        short = name
    return CRATES[owner] + (short,)


def object_functions_xindex(obj: bytes):
    """Yield (symbol names, body, [(offset, type, addend)]) per function section of an ELF REL object."""
    if obj[:4] != b'\x7fELF':
        return
    e_shoff = struct.unpack_from('<Q', obj, 40)[0]
    e_shentsize, e_shnum, _ = struct.unpack_from('<HHH', obj, 58)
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
        body = obj[sh[4]:sh[4] + sh[5]]
        rels = []
        rsh = rela_by_sec.get(sec_i)
        if rsh is not None:
            for pos in range(rsh[4], rsh[4] + rsh[5], 24):
                r_off, r_info, r_add = struct.unpack_from('<QQq', obj, pos)
                rels.append((r_off, r_info & 0xffffffff, r_add))
        yield names, body, rels


def load_node115(data: bytes):
    secs = sections(data)
    text = next(s for s in secs if s['name'] == '.text')
    rodata = next(s for s in secs if s['name'] == '.rodata')
    datarelro = next(s for s in secs if s['name'] == '.data.rel.ro')
    reladyn = next(s for s in secs if s['name'] == '.rela.dyn')
    ro_va, ro_off, ro_end = rodata['address'], rodata['offset'], rodata['address'] + rodata['size']
    dr_va, dr_off, dr_end = datarelro['address'], datarelro['offset'], datarelro['address'] + datarelro['size']
    loc_by_va = {}
    for pos in range(reladyn['offset'], reladyn['offset'] + reladyn['size'], 24):
        r_off, r_info, ptr = struct.unpack_from('<QQq', data, pos)
        if (r_info & 0xffffffff) != 8 or not (dr_va <= r_off <= dr_end - 24 and ro_va <= ptr < ro_end):
            continue
        flen, line, col = struct.unpack_from('<QII', data, dr_off + (r_off - dr_va) + 8)
        if 6 <= flen <= 220 and 1 <= line <= 50000 and 1 <= col <= 500 and ptr + flen <= ro_end:
            raw = data[ro_off + (ptr - ro_va):ro_off + (ptr - ro_va) + flen]
            if raw.endswith(b'.rs') and all(32 <= b < 127 for b in raw):
                loc_by_va[r_off] = f"{raw.decode('ascii')}:{line}"
    _, fdes, _ = fde_extents(data)
    fde_by_start = {f['start']: f['end'] for f in fdes if f['section'] == '.text'}
    return text, loc_by_va, fde_by_start


def is_first_party_location(loc: str) -> bool:
    return '/home/ubuntu/hl/' in loc and 'z_vendor/' not in loc


def location_proof(data, text, loc_by_va, start, relocations):
    """Panic `Location`s referenced via PC32 fields; None if any is first-party."""
    t_va, t_off = text['address'], text['offset']
    locs = set()
    for r in relocations:
        if r['type'] == 2:
            disp = struct.unpack_from('<i', data, t_off + (start - t_va) + r['offset'])[0]
            loc = loc_by_va.get(start + r['offset'] + disp - r['addend'])
            if loc is not None:
                if is_first_party_location(loc):
                    return None
                locs.add(loc)
    return sorted(locs)


def occupied_intervals():
    out = []
    for w in json.loads((ROOT / 'research/byte-windows.json').read_text(encoding="utf-8"))['windows']:
        if w.get('target') == 'node115' and not w.get('id', '').startswith(WAVE20_PREFIX):
            out.append((w['start'], w['end']))
    out.sort()
    merged = []
    for s, e in out:
        if merged and s < merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], e))
        else:
            merged.append((s, e))
    return merged


def overlaps(merged, s, e):
    i = bisect.bisect_right(merged, (s, float('inf')))
    return (i > 0 and merged[i - 1][1] > s) or (i < len(merged) and merged[i][0] < e)


def templates_from_deps(deps: Path, base: str, bin_name: str, harness: str):
    objs = post_lto_objects(deps, base, bin_name)
    if not objs:
        raise SystemExit(f'No {base} post-LTO objects in {deps}')
    tpls = {}
    for o in objs:
        for names, body, rels in object_functions_xindex(o.read_bytes()):
            sym = names[0]
            cls = classify_symbol(sym)
            if cls is None or len(body) < MIN_BYTES:
                continue
            rows, masked, ok = [], set(), True
            for off, typ, add in rels:
                if typ not in (2, 4, 9, 41, 42):
                    ok = False
                    break
                rows.append({'offset': off, 'width': 4, 'type': typ, 'addend': add})
                masked.update(range(off, off + 4))
            if not ok or len(body) - len(masked) < MIN_UNMASKED_BYTES:
                continue
            rows.sort(key=lambda r: (r['offset'], r['type'], r['addend']))
            key = (body, tuple((r['offset'], r['type'], r['addend']) for r in rows))
            tpls.setdefault(key, {'symbol': re.sub(r'\.llvm\.\d+$', '', sym), 'class': cls, 'harness': harness,
                                  'body': body, 'relocations': rows})
    return list(tpls.values())


def window_entry(start, end, tsha, boff, bsha, label, index):
    return {
        'id': f'{WINDOW_PREFIX}{start:x}',
        'label': label,
        'component': 'foundation',
        'dependency': 'vendored-crates',
        'target': 'node115',
        'start': start,
        'end': end,
        'target_body_sha256': tsha,
        'source': {'path': f'{REL_HERE}/bodies.bin', 'encoding': 'binary', 'offset': boff, 'body_sha256': bsha},
        'source_kind': 'published-crate rebuild',
        'boundary_basis': BOUNDARY_BASIS,
        'evidence': f'{REL_HERE}/windows.json',
        'relocations': {'path': f'{REL_HERE}/windows.json', 'pointer': ['records', index, 'relocations']},
    }


def candidate_fdes(fde_by_start, occ):
    bucket = json.loads(BUCKET_FILE.read_text(encoding="utf-8"))
    if bucket['target_sha256'] != TARGET_SHA256:
        raise SystemExit('bucket_fdes.json target mismatch')
    cands = {}
    for s in bucket['fdes']:
        e = fde_by_start.get(s)
        if e is None or not (BAND_START <= s < BAND_END) or e - s < MIN_BYTES or overlaps(occ, s, e):
            continue
        cands.setdefault(e - s, []).append((s, e))
    return cands


def generate(deps_dirs):
    data = (ROOT / TARGET).read_bytes()
    if sha(data) != TARGET_SHA256:
        raise SystemExit('Target SHA-256 mismatch')
    text, loc_by_va, fde_by_start = load_node115(data)
    t_va, t_off = text['address'], text['offset']
    occ = occupied_intervals()
    cands = candidate_fdes(fde_by_start, occ)
    matched = {}
    rejected_fp = 0
    per_harness = Counter()
    for (hdir, base, bin_name), deps in zip(HARNESSES, deps_dirs):
        for tpl in templates_from_deps(Path(deps), base, bin_name, hdir):
            body = tpl['body']
            for s, e in cands.get(len(body), []):
                tgt = data[t_off + s - t_va:t_off + e - t_va]
                res = compare(body, tgt, tpl['relocations'])
                if not res['relocation_qualified']:
                    continue
                per_harness[hdir] += 1
                if s in matched:
                    continue
                locs = location_proof(data, text, loc_by_va, s, tpl['relocations'])
                if locs is None:
                    rejected_fp += 1
                    continue
                matched[s] = (s, e, tpl, res, locs, sha(tgt))
    rows = sorted(matched.values(), key=lambda r: r[0])
    for a, b in zip(rows, rows[1:]):
        if b[0] < a[1]:
            raise SystemExit(f'internal overlap at {b[0]:#x}')
    buf, index = bytearray(), {}
    windows, records = [], []
    by_family, fam_bytes, fam_raw = Counter(), Counter(), Counter()
    by_harness, h_bytes = Counter(), Counter()
    for i, (s, e, tpl, res, locs, tsha) in enumerate(rows):
        body = tpl['body']
        bsha = sha(body)
        if bsha not in index:
            index[bsha] = len(buf)
            buf.extend(body)
        crate, ver, lic, short = tpl['class']
        label = f'{crate} ({ver}) {short}'
        windows.append(window_entry(s, e, tsha, index[bsha], bsha, label, i))
        records.append({'id': windows[-1]['id'], 'start': s, 'end': e, 'source_offset': index[bsha],
                        'source_body_sha256': bsha, 'harness': tpl['harness'], 'crate': crate,
                        'crate_version': ver, 'license': lic, 'source_symbol': tpl['symbol'], 'bytes': e - s,
                        'raw_equal_bytes': res['raw_equal_bytes'], 'non_relocation_differences': 0,
                        'locations': locs, 'relocations': tpl['relocations']})
        fam = f'{short} [{e - s} B]'
        by_family[fam] += 1
        fam_bytes[fam] += e - s
        fam_raw[fam] += res['raw_equal_bytes']
        by_harness[tpl['harness']] += 1
        h_bytes[tpl['harness']] += e - s
    (HERE / 'bodies.bin').write_bytes(bytes(buf))
    total = sum(r['bytes'] for r in records)
    raw = sum(r['raw_equal_bytes'] for r in records)
    bucket = json.loads(BUCKET_FILE.read_text(encoding="utf-8"))
    doc = {
        'schema_version': 1,
        'work_item': HERE.name,
        'target': TARGET,
        'target_sha256': TARGET_SHA256,
        'toolchain': TOOLCHAIN,
        'profile': PROFILE,
        'window_prefix': WINDOW_PREFIX,
        'band': [BAND_START, BAND_END],
        'summary': {
            'windows': len(windows), 'bytes': total, 'raw_equal_bytes': raw,
            'unique_bodies': len(index), 'bodies_bin_bytes': len(buf), 'bodies_bin_sha256': sha(bytes(buf)),
            'bucket_fdes': bucket['fde_count'], 'bucket_bytes': bucket['fde_bytes'],
            'candidate_fdes': sum(len(v) for v in cands.values()),
            'location_proven_windows': sum(1 for r in records if r['locations']),
            'rejected_first_party_location': rejected_fp,
            'relocation_fields': dict(sorted(Counter(r['type'] for rec in records for r in rec['relocations']).items())),
            'by_family': {k: {'windows': by_family[k], 'bytes': fam_bytes[k], 'raw_equal_bytes': fam_raw[k]}
                          for k in sorted(by_family)},
            'by_harness': {k: {'windows': by_harness[k], 'bytes': h_bytes[k]} for k in sorted(by_harness)},
            'qualified_matches_per_harness_before_dedup': dict(sorted(per_harness.items())),
        },
        'windows': windows,
        'records': records,
    }
    (HERE / 'windows.json').write_text(json.dumps(doc, indent=1) + '\n', encoding="utf-8")
    print(f'GENERATED {len(windows)} windows / {total} B ({raw} B raw-equal), '
          f'{len(index)} unique bodies ({len(buf)} B), rejected_fp_loc={rejected_fp}, by_harness={dict(by_harness)}')


def rebuild(target_root: Path):
    out = []
    for hdir, _base, _bin in HARNESSES:
        tdir = target_root / hdir
        env = dict(os.environ, RUSTFLAGS='-C save-temps', CARGO_TARGET_DIR=str(tdir))
        env.setdefault('CARGO_BUILD_JOBS', '2')
        subprocess.run(['cargo', '+1.95.0', 'build', '--manifest-path', str(HERE / hdir / 'Cargo.toml'),
                        '--release', '--target', 'x86_64-unknown-linux-gnu', '--offline', '--locked'],
                       env=env, check=True)
        out.append(tdir / 'x86_64-unknown-linux-gnu/release/deps')
    return out


def verify(do_rebuild=False, windows_path=None, bodies_path=None, quiet=False):
    data = (ROOT / TARGET).read_bytes()
    if sha(data) != TARGET_SHA256:
        raise SystemExit('Target SHA-256 mismatch')
    text, loc_by_va, fde_by_start = load_node115(data)
    t_va, t_off = text['address'], text['offset']
    occ = occupied_intervals()
    doc = json.loads(Path(windows_path or HERE / 'windows.json').read_text(encoding="utf-8"))
    bodies = Path(bodies_path or HERE / 'bodies.bin').read_bytes()
    summ = doc['summary']
    if sha(bodies) != summ['bodies_bin_sha256'] or len(bodies) != summ['bodies_bin_bytes']:
        raise SystemExit('bodies.bin digest/size mismatch')
    if doc['target_sha256'] != TARGET_SHA256 or doc['window_prefix'] != WINDOW_PREFIX:
        raise SystemExit('Header mismatch')
    bucket = set(json.loads(BUCKET_FILE.read_text(encoding="utf-8"))['fdes'])
    windows, records = doc['windows'], doc['records']
    if len(windows) != len(records) or len(windows) != summ['windows']:
        raise SystemExit('Window/record count mismatch')
    rebuilt = None
    if do_rebuild:
        with tempfile.TemporaryDirectory(prefix='w20b-') as td:
            rebuilt = {}
            for (hdir, base, bin_name), deps in zip(HARNESSES, rebuild(Path(td))):
                rebuilt[hdir] = {sha(t['body']) for t in templates_from_deps(deps, base, bin_name, hdir)}
    keys = ['id', 'label', 'component', 'dependency', 'target', 'start', 'end', 'target_body_sha256',
            'source', 'source_kind', 'boundary_basis', 'evidence', 'relocations']
    prev_end, total, raw, ids = -1, 0, 0, set()
    for i, (w, rec) in enumerate(zip(windows, records)):
        wid = w['id']
        if list(w) != keys or not wid.startswith(WINDOW_PREFIX) or wid in ids:
            raise SystemExit(f'Bad window entry/keys: {wid}')
        ids.add(wid)
        s, e = w['start'], w['end']
        if wid != f'{WINDOW_PREFIX}{s:x}' or rec['id'] != wid or rec['start'] != s or rec['end'] != e:
            raise SystemExit(f'Record mismatch: {wid}')
        if w['target'] != 'node115' or w['component'] != 'foundation' or w['dependency'] != 'vendored-crates':
            raise SystemExit(f'Attribution mismatch: {wid}')
        if w['relocations'] != {'path': f'{REL_HERE}/windows.json', 'pointer': ['records', i, 'relocations']}:
            raise SystemExit(f'Relocation pointer mismatch: {wid}')
        cls = classify_symbol(rec['source_symbol'])
        if cls is None or cls[0] != rec['crate'] or not w['label'].startswith(f'{cls[0]} ({cls[1]}) '):
            raise SystemExit(f'Symbol attribution mismatch: {wid}')
        if rec['harness'] not in {h[0] for h in HARNESSES}:
            raise SystemExit(f'Unknown harness: {wid}')
        if s < prev_end:
            raise SystemExit(f'Overlap/unsorted at {wid}')
        prev_end = e
        if not (BAND_START <= s < BAND_END) or s not in bucket or fde_by_start.get(s) != e:
            raise SystemExit(f'{wid} is not a complete .eh_frame .text FDE of the bucket band')
        if overlaps(occ, s, e):
            raise SystemExit(f'{wid} overlaps research/byte-windows.json')
        src = w['source']
        body = bodies[src['offset']:src['offset'] + (e - s)]
        if len(body) != e - s or sha(body) != src['body_sha256'] or src['body_sha256'] != rec['source_body_sha256'] \
                or src['offset'] != rec['source_offset']:
            raise SystemExit(f'Source body mismatch: {wid}')
        if rebuilt is not None and src['body_sha256'] not in rebuilt[rec['harness']]:
            raise SystemExit(f'Rebuilt harness did not reproduce body of {wid}')
        tgt = data[t_off + s - t_va:t_off + e - t_va]
        if sha(tgt) != w['target_body_sha256']:
            raise SystemExit(f'Target digest mismatch: {wid}')
        rels = rec['relocations']
        masked = {k for r in rels for k in range(r['offset'], r['offset'] + 4)}
        if len(body) - len(masked) < MIN_UNMASKED_BYTES:
            raise SystemExit(f'Mask gate: {wid}')
        res = compare(body, tgt, rels)
        if not res['relocation_qualified'] or res['non_relocation_difference_offsets'] \
                or res['raw_equal_bytes'] != rec['raw_equal_bytes']:
            raise SystemExit(f'compare() failed: {wid}')
        if location_proof(data, text, loc_by_va, s, rels) != rec['locations']:
            raise SystemExit(f'Location gate failed: {wid}')
        total += e - s
        raw += res['raw_equal_bytes']
    if total != summ['bytes'] or raw != summ['raw_equal_bytes']:
        raise SystemExit('Aggregate mismatch')
    if not quiet:
        print(f'PASS: {len(windows)} windows, {total} B ({raw} B raw-equal, {total - raw} B relocation-masked '
              f'differences, 0 non-relocation differences), 0 overlaps, rebuild={do_rebuild}')
    return len(windows), total, raw


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--generate', nargs=2, type=Path, metavar=('DEPS_HARNESS', 'DEPS_HARNESS_C'))
    ap.add_argument('--verify', action='store_true')
    ap.add_argument('--rebuild', action='store_true')
    a = ap.parse_args()
    if a.generate:
        generate(a.generate)
    else:
        verify(do_rebuild=a.rebuild)


if __name__ == '__main__':
    main()
