#!/usr/bin/env python3
"""RE-005 Wave-20 serde-core census for node #115.

Matches rustc 1.95.0 ThinLTO compilations of unmodified crates.io
serde_core 1.0.229 `SeqDeserializer<Copied<slice::Iter<u8>>, rmp_serde::decode::Error>`
monomorphizations (the rmp-serde 1.3.0 `Bin*` -> `visit_seq` path) against complete
`.eh_frame` `.text` FDEs of node #115, and re-verifies every registered window.

  --generate DEPS_DIR   harvest harness objects, match, write windows.json + bodies.bin
  --verify              re-derive every window from bodies.bin + the target (default)
  --rebuild             with --verify: rebuild the harness offline and require every body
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
PACKET_REL = 'research/work-items/' + HERE.name
TARGET = 'artifacts/node/115/hl-node'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
WINDOW_PREFIX = 'node115-w20-serde-core-'
HARNESS_LIB = 'hl_node115_w20_sc_lib'
HARNESS_BIN = 'hl_node115_w20_sc_bin'
MIN_BYTES = 64
MIN_UNMASKED_BYTES = 48
ALLOWED_KINDS = (2, 4, 9, 41, 42)
VALUE_RS = '/z_vendor/serde_core/src/de/value.rs'
SEQDE_U8 = ('serde_core::de::value::SeqDeserializer<core::iter::adapters::copied::Copied<'
            'core::slice::iter::Iter<u8>>, rmp_serde::decode::Error>')
TOOLCHAIN = 'rustc 1.95.0 (59807616e 2026-04-14)'
PROFILE = ('workspace rlib+bin, opt-level=3, overflow-checks=true, lto="thin", codegen-units=16 (default), '
           'tikv-jemallocator=0.6.0, RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0", --offline --locked')
BOUNDARY = ('Complete .eh_frame .text FDE matched to rustc 1.95.0 ThinLTO serde_core 1.0.229 '
            'SeqDeserializer<Copied<Iter<u8>>, rmp_serde::decode::Error> layout-sweep monomorphization '
            'with PIE .data.rel.ro serde_core value.rs Location gate')

sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402
from byte_progress import compare  # noqa: E402


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------- objects

def demangle(names):
    if not names:
        return []
    out = subprocess.run(['c++filt'], input='\n'.join(names), capture_output=True, text=True, check=True).stdout
    return [re.sub(r'\[[0-9a-f]{16}\]', '', s) for s in out.split('\n')[:len(names)]]


def object_functions(obj: bytes):
    """Yield (symbol, body, [(offset, type, addend)]) for function-per-section objects."""
    if obj[:4] != b'\x7fELF':
        return
    e_shoff = struct.unpack_from('<Q', obj, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from('<HHH', obj, 58)
    sh0 = struct.unpack_from('<IIQQQQIIQQ', obj, e_shoff)
    if e_shnum == 0:
        e_shnum = sh0[5]
    shs = [struct.unpack_from('<IIQQQQIIQQ', obj, e_shoff + i * e_shentsize) for i in range(e_shnum)]
    symtab = next((s for s in shs if s[1] == 2), None)
    if symtab is None:
        return
    strsh = shs[symtab[6]]
    shndx = None
    for s in shs:
        if s[1] == 18:
            shndx = struct.unpack_from(f'<{s[5] // 4}I', obj, s[4])
    rela = {s[7]: s for s in shs if s[1] == 4}
    names = {}
    for i in range(symtab[5] // 24):
        st_name, st_info, _, st_shndx, st_value, st_size = struct.unpack_from('<IBBHQQ', obj, symtab[4] + i * 24)
        if (st_info & 0xf) != 2 or st_size == 0:
            continue
        sec = shndx[i] if st_shndx == 0xffff and shndx else st_shndx
        if sec == 0 or sec >= e_shnum or st_value != 0 or st_size != shs[sec][5]:
            continue
        o = strsh[4] + st_name
        names.setdefault(sec, obj[o:obj.index(b'\0', o)].decode('utf-8', 'replace'))
    for sec, nm in names.items():
        sh = shs[sec]
        if not (sh[2] & 4):
            continue
        rels = []
        r = rela.get(sec)
        if r:
            for p in range(r[4], r[4] + r[5], 24):
                ro, ri, ra = struct.unpack_from('<QQq', obj, p)
                rels.append((ro, ri & 0xffffffff, ra))
        yield nm, obj[sh[4]:sh[4] + sh[5]], rels


def classify(dsym: str):
    """Return (family, shape) for an admitted serde_core SeqDeserializer<u8> symbol, else None."""
    if 'drop_in_place' in dsym or SEQDE_U8 not in dsym:
        return None
    short = dsym.replace(SEQDE_U8, 'SeqDeU8').replace(HARNESS_LIB + '::', '')
    if short.startswith('<SeqDeU8 as serde_core::de::SeqAccess>::next_element_seed'):
        return 'SeqDeserializer::next_element_seed', short
    if '::visit_seq::<SeqDeU8>' in short:
        if 'VecVisitor' in short:
            return 'VecVisitor::visit_seq', short
        if 'TupleVisitor' in short:
            return 'TupleVisitor::visit_seq', short
        if 'ArrayVisitor' in short:
            return 'ArrayVisitor::visit_seq', short
        if '::deserialize::__Visitor' in short:
            return 'derive __Visitor::visit_seq', short
        if 'SeqVisitor' in short:
            return 'SeqVisitor::visit_seq', short
        return 'visit_seq (other)', short
    return None


def parse_templates(deps_dir: Path):
    objs = sorted(p for p in deps_dir.glob(f'*{HARNESS_BIN}*.rcgu.o'))
    if not objs:
        raise SystemExit(f'No {HARNESS_BIN} .rcgu.o files in {deps_dir}')
    raw = []
    for p in objs:
        for nm, body, rels in object_functions(p.read_bytes()):
            raw.append((nm, body, rels))
    dnames = demangle([r[0] for r in raw])
    templates = {}
    for (nm, body, rels), dsym in zip(raw, dnames):
        cls = classify(dsym)
        if cls is None or len(body) < MIN_BYTES:
            continue
        if any(t not in ALLOWED_KINDS for _, t, _ in rels):
            continue
        rel_dicts = sorted(({'offset': o, 'width': 4, 'kind': t, 'addend': a} for o, t, a in rels),
                           key=lambda r: r['offset'])
        masked = {k for r in rel_dicts for k in range(r['offset'], r['offset'] + 4)}
        if len(body) - len(masked) < MIN_UNMASKED_BYTES or len(masked) * 2 > len(body):
            continue
        key = (body, tuple((r['offset'], r['kind'], r['addend']) for r in rel_dicts))
        templates.setdefault(key, {'symbol': nm, 'demangled': dsym, 'family': cls[0], 'shape': cls[1],
                                   'body': body, 'relocations': rel_dicts})
    return list(templates.values())


# ---------------------------------------------------------------- target

def load_node115(data: bytes):
    secs = sections(data)
    text = next(s for s in secs if s['name'] == '.text')
    ro = next(s for s in secs if s['name'] == '.rodata')
    dr = next(s for s in secs if s['name'] == '.data.rel.ro')
    rd = next(s for s in secs if s['name'] == '.rela.dyn')
    rel = {}
    for pos in range(rd['offset'], rd['offset'] + rd['size'], 24):
        a, i, ad = struct.unpack_from('<QQq', data, pos)
        if (i & 0xffffffff) == 8:
            rel[a] = ad
    ro_end, dr_end = ro['address'] + ro['size'], dr['address'] + dr['size']
    loc = {}
    for va, ptr in rel.items():
        if dr['address'] <= va <= dr_end - 24 and ro['address'] <= ptr < ro_end:
            n, line, col = struct.unpack_from('<QII', data, dr['offset'] + va - dr['address'] + 8)
            if 6 <= n <= 220 and 1 <= line <= 50000 and 1 <= col <= 500 and ptr + n <= ro_end:
                s = data[ro['offset'] + ptr - ro['address']:ro['offset'] + ptr - ro['address'] + n]
                if s.endswith(b'.rs') and all(32 <= b < 127 for b in s):
                    loc[va] = f"{s.decode()}:{line}:{col}"
    _, fdes, _ = fde_extents(data)
    fde_by_start = {f['start']: f['end'] for f in fdes if f['section'] == '.text'}
    return text, loc, fdes, fde_by_start


def location_proof(data, text, loc, start, rels):
    """Locations referenced by PC32 fields; None if any first-party Location is referenced."""
    out = []
    t_va, t_off = text['address'], text['offset']
    for r in rels:
        if r['kind'] != 2:
            continue
        disp = struct.unpack_from('<i', data, t_off + start - t_va + r['offset'])[0]
        va = start + r['offset'] + disp - r['addend']
        if va in loc:
            if '/z_vendor/' not in loc[va] and '/rustc/' not in loc[va]:
                return None
            out.append(loc[va])
    return sorted(set(out))


def occupied_intervals():
    bw = json.loads((ROOT / 'research/byte-windows.json').read_text(encoding="utf-8"))
    iv = sorted((w['start'], w['end']) for w in bw['windows'] if not w['id'].startswith(WAVE20_PREFIX))
    merged = []
    for s, e in iv:
        if merged and s < merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], e))
        else:
            merged.append((s, e))
    return merged


def overlaps(merged, s, e):
    i = bisect.bisect_right(merged, (s, float('inf')))
    return (i > 0 and merged[i - 1][1] > s) or (i < len(merged) and merged[i][0] < e)


_RELATIVE = None


def label_anchor(data, text, start, rels):
    """Recover the derive-generated `&"struct X with N elements"` Expected anchor, if any.

    The anchor is a `&str` static in .data.rel.ro: an R_X86_64_RELATIVE pointer into
    .rodata followed by its length.  Used for labelling only (no credit depends on it).
    """
    global _RELATIVE
    secs = {s['name']: s for s in sections(data)}
    ro, dr, rd = secs['.rodata'], secs['.data.rel.ro'], secs['.rela.dyn']
    if _RELATIVE is None:
        _RELATIVE = {}
        for pos in range(rd['offset'], rd['offset'] + rd['size'], 24):
            a, i, ad = struct.unpack_from('<QQq', data, pos)
            if (i & 0xffffffff) == 8:
                _RELATIVE[a] = ad
    t_va, t_off = text['address'], text['offset']
    for r in rels:
        if r['kind'] != 2:
            continue
        disp = struct.unpack_from('<i', data, t_off + start - t_va + r['offset'])[0]
        va = start + r['offset'] + disp - r['addend']
        ptr = _RELATIVE.get(va)
        if ptr is None or not (dr['address'] <= va < dr['address'] + dr['size']):
            continue
        n = struct.unpack_from('<Q', data, dr['offset'] + va - dr['address'] + 8)[0]
        if not (ro['address'] <= ptr < ro['address'] + ro['size']) or not 8 <= n <= 160:
            continue
        raw = data[ro['offset'] + ptr - ro['address']:ro['offset'] + ptr - ro['address'] + n]
        m = re.fullmatch(rb'(?:struct|tuple struct) [A-Za-z0-9_]+ with \d+ elements?', raw)
        if m:
            return raw.decode()
    return None


# ---------------------------------------------------------------- generate

def generate(deps_dir: Path):
    data = (ROOT / TARGET).read_bytes()
    if sha(data) != TARGET_SHA256:
        raise SystemExit('Target SHA-256 mismatch')
    text, loc, fdes, _ = load_node115(data)
    t_va, t_off = text['address'], text['offset']
    occ = occupied_intervals()
    templates = parse_templates(deps_dir)
    by_len = {}
    for f in fdes:
        if f['section'] != '.text':
            continue
        s, e = f['start'], f['end']
        if e - s >= MIN_BYTES and not overlaps(occ, s, e):
            by_len.setdefault(e - s, []).append(s)
    matched, rejected = {}, Counter()
    for t in sorted(templates, key=lambda t: (t['family'], t['shape'])):
        body = t['body']
        for s in by_len.get(len(body), []):
            if s in matched:
                continue
            tgt = data[t_off + s - t_va:t_off + s - t_va + len(body)]
            res = compare(body, tgt, t['relocations'])
            if not res['relocation_qualified']:
                continue
            locs = location_proof(data, text, loc, s, t['relocations'])
            if locs is None:
                rejected['first_party_location'] += 1
                continue
            if not any(VALUE_RS in x for x in locs):
                rejected['no_value_rs_location'] += 1
                continue
            matched[s] = (t, res, locs, sha(tgt))
    buf, index, windows, records = bytearray(), {}, [], []
    fam_w, fam_b, fam_raw = Counter(), Counter(), Counter()
    for s in sorted(matched):
        t, res, locs, tsha = matched[s]
        body = t['body']
        bsha = sha(body)
        if bsha not in index:
            index[bsha] = len(buf)
            buf.extend(body)
        off = index[bsha]
        e = s + len(body)
        anchor = label_anchor(data, text, s, t['relocations'])
        i = len(records)
        label = f"serde_core (1.0.229) {t['family']} layout shape {t['shape']}"
        if anchor:
            label += f' [target anchor: {anchor}]'
        windows.append({
            'id': f'{WINDOW_PREFIX}{s:x}',
            'label': label[:600],
            'component': 'foundation',
            'dependency': 'vendored-crates',
            'target': 'node115',
            'start': s,
            'end': e,
            'target_body_sha256': tsha,
            'source': {'path': f'{PACKET_REL}/bodies.bin', 'encoding': 'binary', 'offset': off, 'body_sha256': bsha},
            'source_kind': 'published-crate rebuild',
            'boundary_basis': BOUNDARY,
            'evidence': f'{PACKET_REL}/windows.json',
            'relocations': {'path': f'{PACKET_REL}/windows.json', 'pointer': ['records', i, 'relocations']},
        })
        records.append({
            'start': s, 'end': e, 'bytes': e - s,
            'source_offset': off, 'source_body_sha256': bsha, 'target_body_sha256': tsha,
            'raw_equal_bytes': res['raw_equal_bytes'], 'relocation_qualified': True,
            'family': t['family'], 'harness_shape': t['shape'], 'source_symbol': t['symbol'],
            'crate': 'serde_core', 'crate_version': '1.0.229', 'license': 'MIT OR Apache-2.0',
            'target_anchor': anchor, 'locations': locs, 'relocations': t['relocations'],
        })
        fam_w[t['family']] += 1
        fam_b[t['family']] += e - s
        fam_raw[t['family']] += res['raw_equal_bytes']
    total = sum(r['bytes'] for r in records)
    raw = sum(r['raw_equal_bytes'] for r in records)
    doc = {
        'schema_version': 1,
        'work_item': HERE.name,
        'target': {'path': TARGET, 'sha256': TARGET_SHA256},
        'toolchain': TOOLCHAIN,
        'profile': PROFILE,
        'window_prefix': WINDOW_PREFIX,
        'attribution': 'dependency-tagged only (vendored-crates: serde_core 1.0.229 SeqDeserializer path); zero first-party credit',
        'summary': {
            'windows': len(windows), 'bytes': total, 'raw_equal_bytes': raw,
            'unique_bodies': len(index), 'bodies_bin_bytes': len(buf), 'bodies_bin_sha256': sha(bytes(buf)),
            'templates_harvested': len(templates), 'rejected': dict(rejected),
            'by_family': {k: {'windows': fam_w[k], 'bytes': fam_b[k], 'raw_equal_bytes': fam_raw[k]} for k in sorted(fam_w)},
        },
        'windows': windows,
        'records': records,
    }
    (HERE / 'bodies.bin').write_bytes(bytes(buf))
    (HERE / 'windows.json').write_text(json.dumps(doc, indent=1) + '\n', encoding="utf-8")
    print(f'GENERATED {len(windows)} windows / {total:,} B ({raw:,} raw-equal), {len(index)} bodies, '
          f'{len(templates)} templates, rejected={dict(rejected)}')
    for k in sorted(fam_w):
        print(f'  {k}: {fam_w[k]} windows / {fam_b[k]:,} B')


# ---------------------------------------------------------------- verify

def rebuild_harness() -> Path:
    """Clean the two harness packages and rebuild them offline/locked; return the deps dir."""
    env = dict(os.environ)
    env['RUSTFLAGS'] = '-C save-temps -C symbol-mangling-version=v0'
    target_dir = Path(env.get('CARGO_TARGET_DIR') or ROOT / 'work/target/w20-serde-core')
    env['CARGO_TARGET_DIR'] = str(target_dir)
    env.setdefault('CARGO_BUILD_JOBS', '2')
    manifest = str(HERE / 'harness/Cargo.toml')
    subprocess.run(['cargo', '+1.95.0', 'clean', '--release', '--offline', '--manifest-path', manifest,
                    '-p', HARNESS_LIB, '-p', HARNESS_BIN], env=env, check=True)
    deps = target_dir / 'release/deps'
    for stale in deps.glob(f'*{HARNESS_BIN}*.rcgu.o'):
        stale.unlink()
    subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked',
                    '--manifest-path', manifest], env=env, check=True)
    return deps


def verify(rebuild=False):
    data = (ROOT / TARGET).read_bytes()
    if sha(data) != TARGET_SHA256:
        raise SystemExit('Target SHA-256 mismatch')
    text, loc, _, fde_by_start = load_node115(data)
    t_va, t_off = text['address'], text['offset']
    occ = occupied_intervals()
    doc = json.loads((HERE / 'windows.json').read_text(encoding="utf-8"))
    bodies = (HERE / 'bodies.bin').read_bytes()
    summ = doc['summary']
    if sha(bodies) != summ['bodies_bin_sha256'] or len(bodies) != summ['bodies_bin_bytes']:
        raise SystemExit('bodies.bin digest/size mismatch')
    rebuilt = None
    if rebuild:
        rebuilt = {sha(t['body']) for t in parse_templates(rebuild_harness())}
    ws, recs = doc['windows'], doc['records']
    if len(ws) != len(recs) or len(ws) != summ['windows']:
        raise SystemExit('window/record count mismatch')
    keys = {'id', 'label', 'component', 'dependency', 'target', 'start', 'end', 'target_body_sha256',
            'source', 'source_kind', 'boundary_basis', 'evidence', 'relocations'}
    prev, tot, raw, ids = -1, 0, 0, set()
    for i, (w, r) in enumerate(zip(ws, recs)):
        wid = w['id']
        if set(w) != keys or not wid.startswith(WINDOW_PREFIX) or wid in ids:
            raise SystemExit(f'bad window entry {wid}')
        ids.add(wid)
        if (w['component'], w['dependency'], w['target']) != ('foundation', 'vendored-crates', 'node115'):
            raise SystemExit(f'bad attribution {wid}')
        if w['relocations'] != {'path': f'{PACKET_REL}/windows.json', 'pointer': ['records', i, 'relocations']}:
            raise SystemExit(f'bad relocation pointer {wid}')
        s, e = w['start'], w['end']
        if type(s) is not int or type(e) is not int or s < prev:
            raise SystemExit(f'unsorted/overlapping {wid}')
        prev = e
        if fde_by_start.get(s) != e:
            raise SystemExit(f'{wid} is not a complete .eh_frame FDE')
        if overlaps(occ, s, e):
            raise SystemExit(f'{wid} overlaps research/byte-windows.json')
        src = w['source']
        body = bodies[src['offset']:src['offset'] + (e - s)]
        if len(body) != e - s or sha(body) != src['body_sha256'] or r['source_body_sha256'] != src['body_sha256']:
            raise SystemExit(f'source body mismatch {wid}')
        if (r['start'], r['end'], r['source_offset']) != (s, e, src['offset']):
            raise SystemExit(f'record mismatch {wid}')
        if rebuilt is not None and src['body_sha256'] not in rebuilt:
            raise SystemExit(f'rebuilt harness did not reproduce {wid}')
        rels = r['relocations']
        if any(x['kind'] not in ALLOWED_KINDS or x['width'] != 4 for x in rels):
            raise SystemExit(f'bad relocation kind {wid}')
        masked = {k for x in rels for k in range(x['offset'], x['offset'] + 4)}
        if len(body) < MIN_BYTES or len(body) - len(masked) < MIN_UNMASKED_BYTES or 2 * len(masked) > len(body):
            raise SystemExit(f'mask gate {wid}')
        tgt = data[t_off + s - t_va:t_off + e - t_va]
        if sha(tgt) != w['target_body_sha256']:
            raise SystemExit(f'target digest {wid}')
        res = compare(body, tgt, rels)
        if not res['relocation_qualified'] or res['raw_equal_bytes'] != r['raw_equal_bytes']:
            raise SystemExit(f'compare failed {wid}')
        locs = location_proof(data, text, loc, s, rels)
        if locs is None or locs != r['locations'] or not any(VALUE_RS in x for x in locs):
            raise SystemExit(f'Location gate failed {wid}')
        if r['family'] == 'derive __Visitor::visit_seq':
            anchor = label_anchor(data, text, s, rels)
            m = re.search(r'<<([ST])(\d)<', r['harness_shape'])
            if anchor is None or anchor != r['target_anchor'] or m is None or \
                    int(re.search(r'with (\d+) element', anchor).group(1)) != int(m.group(2)):
                raise SystemExit(f'derive arity/anchor gate failed {wid}')
        tot += e - s
        raw += res['raw_equal_bytes']
    if tot != summ['bytes'] or raw != summ['raw_equal_bytes']:
        raise SystemExit('aggregate mismatch')
    print(f'PASS: {len(ws)} windows / {tot:,} B relocation-qualified ({raw:,}/{tot:,} = '
          f'{100 * raw / max(tot, 1):.2f}% raw-equal), complete FDEs, value.rs Location-gated, '
          f'0 overlaps with research/byte-windows.json, rebuild={rebuild}')
    return doc


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--generate', type=Path)
    ap.add_argument('--verify', action='store_true')
    ap.add_argument('--rebuild', action='store_true')
    a = ap.parse_args()
    if a.generate:
        generate(a.generate)
    else:
        verify(rebuild=a.rebuild)


if __name__ == '__main__':
    main()
