#!/usr/bin/env python3
"""RE-004 Wave-20 fp-l1 census: first-party `l1` reconstructions byte-matched to node #115.

--generate DEPS_DIR  rebuild windows.json + bodies.bin from the post-ThinLTO harness objects
--verify             re-derive every window from bodies.bin + the target (default)
--rebuild            with --verify: rebuild the harness offline into a temp dir and require
                     every committed body to be reproduced byte-for-byte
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
from pathlib import Path

HERE = Path(__file__).resolve().parent


def find_repo_root(start):
    for p in (start, *start.parents):
        if (p / 'artifacts/node/115/hl-node').is_file() and (p / 'tools/byte_progress.py').is_file():
            return p
    raise SystemExit('Could not locate repository root')


ROOT = find_repo_root(HERE)
# Overlap baseline is the pre-Wave-20 registry: windows from sibling Wave-20
# packets (including this one) are excluded here, and cross-packet duplicates
# are resolved and verified by RE-001-node115-wave20-consolidation.
WAVE20_PREFIX = 'node115-w20-'
REL = HERE.relative_to(ROOT).as_posix()
TARGET = 'artifacts/node/115/hl-node'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PREFIX = 'node115-w20-fp-l1-'
WORKLIST = 'work/wave20/fp-l1.json'
CRATE = 'hl_w20_fpl1_l1'
MIN_BYTES = 64
MIN_UNMASKED = 48
TOOLCHAIN = 'rustc 1.95.0 (59807616e 2026-04-14)'
PROFILE = ('cargo +1.95.0 build --release --target x86_64-unknown-linux-gnu --offline --locked; '
           'profile opt-level=3, overflow-checks=true, lto="thin" (workspace rlibs + bin, '
           'tikv-jemallocator =0.6.0); RUSTFLAGS="-C save-temps" only to retain post-LTO objects')
COMPONENT_BY_PATH = (
    ('l1/src/books.rs', 'orderbook'), ('l1/src/book', 'orderbook'),
    ('l1/src/spot_meta.rs', 'assets'), ('l1/src/perp_meta.rs', 'assets'), ('l1/src/qtys', 'assets'),
    ('l1/src/asset', 'assets'), ('l1/src/dex_registry', 'dex-registry'), ('l1/src/exchange', 'exchange'),
    ('l1/src/abci', 'abci'), ('l1/src/clearinghouse', 'risk'), ('l1/src/spot_clearinghouse', 'risk'),
    ('l1/src/fees', 'fees'), ('l1/src/evm', 'evm'), ('l1/src/action', 'action-wire'),
    ('l1/src/staking.rs', 'staking'), ('l1/src/c_staking', 'staking'), ('l1/src/bridge', 'bridge'),
    ('l1/src/nonce_set.rs', 'l1-shared'), ('l1/src/utils.rs', 'l1-shared'), ('l1/src/bole', 'risk'),
)

sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402


def sha(b):
    return hashlib.sha256(b).hexdigest()


def load_target():
    data = (ROOT / TARGET).read_bytes()
    if sha(data) != TARGET_SHA256:
        raise SystemExit('target SHA-256 mismatch')
    text = next(s for s in sections(data) if s['name'] == '.text')
    _, fdes, _ = fde_extents(data)
    fde_end = {f['start']: f['end'] for f in fdes if f['section'] == '.text'}
    return data, text, fde_end


def tbytes(data, text, s, e):
    off = text['offset'] + s - text['address']
    return data[off:off + (e - s)]


def occupied_intervals():
    bw = json.loads((ROOT / 'research/byte-windows.json').read_text(encoding="utf-8"))
    iv = sorted((w['start'], w['end']) for w in bw['windows']
                if w.get('target') == 'node115' and not w['id'].startswith(WAVE20_PREFIX))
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


def component_for(attribution):
    path = attribution.split(':', 1)[-1]
    for prefix, comp in COMPONENT_BY_PATH:
        if path.startswith(prefix):
            return comp
    raise SystemExit(f'no component mapping for {attribution}')


def object_functions(obj):
    """Yield (names, body, [(offset, type, addend)]) for whole-section STT_FUNC symbols."""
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
    by_sec = {}
    for i in range(sym_sh[5] // 24):
        st_name, st_info, _, st_shndx, st_value, st_size = struct.unpack_from('<IBBHQQ', obj, sym_sh[4] + i * 24)
        if st_size == 0 or (st_info & 0xf) != 2:
            continue
        sec = shndx[i] if st_shndx == 0xffff and shndx else st_shndx
        if sec == 0 or sec >= e_shnum or st_value != 0 or st_size != shs[sec][5]:
            continue
        off = str_sh[4] + st_name
        by_sec.setdefault(sec, []).append(obj[off:obj.index(b'\0', off)].decode('utf-8', 'replace'))
    for sec, names in by_sec.items():
        sh = shs[sec]
        if not sh[2] & 4:
            continue
        rels = []
        r = rela.get(sec)
        if r:
            for pos in range(r[4], r[4] + r[5], 24):
                o, info, a = struct.unpack_from('<QQq', obj, pos)
                rels.append((o, info & 0xffffffff, a))
        yield sorted(names), obj[sh[4]:sh[4] + sh[5]], rels


SYSROOT_DEPS = {'core': 'rust-core', 'alloc': 'rust-alloc', 'std': 'rust-std'}


def classify(sym, in_l1_object=True):
    """Return (accepted, dependency) for a compiled symbol.

    First-party: functions/closures/impls owned by the harness `l1` crate.
    Sysroot instantiations (core/alloc/std generics monomorphized over harness
    closures or types, e.g. `Map::try_fold`, `Vec::from_iter`) are accepted
    but tagged with their sysroot `dependency`, never credited as first-party.
    """
    if 'drop_in_place' in sym:
        return False, None
    if sym.startswith(f'_ZN{len(CRATE)}{CRATE}'):
        return True, None
    m = re.match(r'^_ZN\d+_\$LT\$([A-Za-z_][A-Za-z0-9_]*)\.\.', sym)
    if m and m.group(1) == CRATE:
        return True, None
    if m and m.group(1) in SYSROOT_DEPS and in_l1_object:
        # legacy mangling hides type arguments; instantiation inside the
        # harness l1 crate's own (post-LTO) object is the first-party link
        return True, SYSROOT_DEPS[m.group(1)]
    return False, None


def short_label(sym):
    s = re.sub(r'17h[0-9a-f]{16}E$', '', sym)
    s = re.sub(r'^_ZN', '', s)
    parts, i = [], 0
    while i < len(s) and s[i].isdigit():
        j = i
        while s[j].isdigit():
            j += 1
        n = int(s[i:j])
        parts.append(s[j:j + n])
        i = j + n
    lab = '::'.join(p for p in parts if p != CRATE)
    lab = lab.replace('_$u7b$$u7b$closure$u7d$$u7d$', '{{closure}}').replace('$LT$', '<').replace('$GT$', '>')
    return re.sub(r'_t[0-9a-f]{7}(_[a-z])?', '', lab)


def sysroot_label(sym):
    s = re.sub(r'17h[0-9a-f]{16}E$', '', sym)
    owner = re.match(r'^_ZN\d+_\$LT\$([A-Za-z0-9_.]+?)\$LT\$', s)
    fn = re.search(r'\d+([A-Za-z_][A-Za-z0-9_]*)$', s)
    o = owner.group(1).replace('..', '::') if owner else '?'
    return f'{o}::{fn.group(1) if fn else "?"}'


def templates(deps):
    objs = sorted(Path(deps).glob('hl_w20_fpl1_bin-*.rcgu.o*'))
    objs = [p for p in objs if p.name.endswith('.o')]
    if not objs:
        raise SystemExit(f'no post-LTO objects in {deps}')
    out = {}
    for p in objs:
        for names, body, rels in object_functions(p.read_bytes()):
            in_l1 = f'.{CRATE}-' in p.name
            cls = [(n, classify(n, in_l1)) for n in names]
            fp = [(n, c[1]) for n, c in cls if c[0]]
            if not fp or len(body) < MIN_BYTES:
                continue
            # prefer a first-party name when MergeFunctions aliased several symbols
            fp.sort(key=lambda x: (x[1] is not None, x[0]))
            rd = []
            ok = True
            for o, t, a in rels:
                if t not in (2, 4, 9, 41, 42):
                    ok = False
                    break
                rd.append({'offset': o, 'width': 4, 'kind': t, 'addend': a})
            if not ok:
                continue
            rd.sort(key=lambda r: r['offset'])
            out.setdefault(sha(body), (fp[0][0], fp[0][1], body, rd, in_l1))
    return list(out.values())


def generate(deps):
    data, text, fde_end = load_target()
    occ = occupied_intervals()
    work = json.loads((ROOT / WORKLIST).read_text(encoding="utf-8"))
    if work['target_sha256'] != TARGET_SHA256:
        raise SystemExit('work list digest mismatch')
    cands = {}
    attrib = {}
    for x in work['fdes']:
        s, e = int(x['start'], 16), int(x['end'], 16)
        if fde_end.get(s) != e or overlaps(occ, s, e):
            continue
        cands.setdefault(e - s, []).append(s)
        attrib[s] = x['attribution']
    matched = {}
    for sym, dep, body, rels, in_l1 in templates(deps):
        masked = {k for r in rels for k in range(r['offset'], r['offset'] + 4)}
        if len(body) - len(masked) < MIN_UNMASKED:
            continue
        for s in cands.get(len(body), []):
            if s in matched:
                continue
            res = compare(body, tbytes(data, text, s, s + len(body)), rels)
            if res['relocation_qualified']:
                matched[s] = (sym, dep, body, rels, res, in_l1)
    bodies = bytearray()
    index = {}
    windows, relocs, records = [], [], []
    for i, s in enumerate(sorted(matched)):
        sym, dep, body, rels, res, in_l1 = matched[s]
        e = s + len(body)
        bs = sha(body)
        if bs not in index:
            index[bs] = len(bodies)
            bodies += body
        comp = component_for(attrib[s])
        lab = short_label(sym) if dep is None else sysroot_label(sym)
        lead = attrib[s].split(":", 1)[1]
        w = {
            'id': f'{PREFIX}{comp}-{s:x}',
            'label': (f'{lab} (Wave-20 fp-l1 reconstruction; lead {lead})' if dep is None else
                      f'{lab} sysroot generic instantiated by reconstructed l1 code (Wave-20 fp-l1; lead {lead})'),
            'component': comp,
            'target': 'node115',
            'start': s,
            'end': e,
            'target_body_sha256': sha(tbytes(data, text, s, e)),
            'source': {'path': f'{REL}/bodies.bin', 'encoding': 'binary', 'offset': index[bs], 'body_sha256': bs},
            'source_kind': 'first-party rebuild' if dep is None else 'sysroot-crate rebuild',
            'boundary_basis': ('Complete .eh_frame .text FDE matched to rustc 1.95.0 workspace ThinLTO '
                               'independently authored l1 reconstruction (Wave-20 fp-l1)'),
            'evidence': f'{REL}/README.md',
            'relocations': {'path': f'{REL}/windows.json', 'pointer': ['relocations', i]},
        }
        if dep is not None:
            w['dependency'] = dep
        windows.append(w)
        relocs.append(rels)
        records.append({'id': windows[-1]['id'], 'compiled_symbol': sym, 'bytes': len(body),
                        'compiled_in_l1_object': in_l1,
                        'raw_equal_bytes': res['raw_equal_bytes'],
                        'relocation_bytes': res['relocation_bytes'],
                        'non_relocation_difference_offsets': [], 'attribution_lead': attrib[s]})
    total = sum(w['end'] - w['start'] for w in windows)
    raw = sum(r['raw_equal_bytes'] for r in records)
    doc = {
        'schema_version': 1,
        'work_item': HERE.name,
        'target': {'path': TARGET, 'sha256': TARGET_SHA256},
        'toolchain': TOOLCHAIN,
        'profile': PROFILE,
        'window_prefix': PREFIX,
        'summary': {'windows': len(windows), 'bytes': total, 'raw_equal_bytes': raw,
                    'unique_bodies': len(index), 'bodies_bin_bytes': len(bodies),
                    'bodies_bin_sha256': sha(bytes(bodies))},
        'windows': windows,
        'relocations': relocs,
        'records': records,
    }
    (HERE / 'bodies.bin').write_bytes(bytes(bodies))
    (HERE / 'windows.json').write_text(json.dumps(doc, indent=1) + '\n', encoding="utf-8")
    print(f'GENERATED {len(windows)} windows / {total} B ({raw} raw-equal), {len(index)} unique bodies')


def rebuild():
    with tempfile.TemporaryDirectory(prefix='w20-fp-l1-') as tmp:
        td = Path(tmp)
        env = dict(os.environ, RUSTFLAGS='-C save-temps', CARGO_TARGET_DIR=str(td),
                   CARGO_BUILD_JOBS=os.environ.get('CARGO_BUILD_JOBS', '2'))
        subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--target', 'x86_64-unknown-linux-gnu',
                        '--offline', '--locked', '--manifest-path', str(HERE / 'harness/Cargo.toml')],
                       env=env, check=True)
        return {sha(t[2]) for t in templates(td / 'x86_64-unknown-linux-gnu/release/deps')}


def verify(do_rebuild=False, doc=None, bodies=None, quiet=False):
    data, text, fde_end = load_target()
    occ = occupied_intervals()
    doc = doc or json.loads((HERE / 'windows.json').read_text(encoding="utf-8"))
    bodies = bodies if bodies is not None else (HERE / 'bodies.bin').read_bytes()
    sm = doc['summary']
    if sha(bodies) != sm['bodies_bin_sha256'] or len(bodies) != sm['bodies_bin_bytes']:
        raise ValueError('bodies.bin digest mismatch')
    rebuilt = rebuild() if do_rebuild else None
    ws = doc['windows']
    if len(ws) != sm['windows'] or len(doc['relocations']) != len(ws):
        raise ValueError('window count mismatch')
    keys = {'id', 'label', 'component', 'target', 'start', 'end', 'target_body_sha256', 'source',
            'source_kind', 'boundary_basis', 'evidence', 'relocations'}
    seen, prev, total, raw = set(), -1, 0, 0
    for i, w in enumerate(ws):
        dep = w.get('dependency')
        want = keys | ({'dependency'} if dep is not None else set())
        if set(w) != want or not w['id'].startswith(PREFIX) or w['id'] in seen:
            raise ValueError(f'bad window entry {w.get("id")}')
        if dep is None and w['source_kind'] != 'first-party rebuild':
            raise ValueError(f'{w["id"]} first-party window with non-first-party source kind')
        if dep is not None and (dep not in SYSROOT_DEPS.values() or w['source_kind'] != 'sysroot-crate rebuild'):
            raise ValueError(f'{w["id"]} bad dependency attribution')
        sym = doc['records'][i]['compiled_symbol']
        if classify(sym, doc['records'][i]['compiled_in_l1_object']) != (True, dep):
            raise ValueError(f'{w["id"]} attribution does not match compiled symbol')
        seen.add(w['id'])
        s, e = w['start'], w['end']
        if s < prev:
            raise ValueError(f'unsorted/overlapping {w["id"]}')
        prev = e
        if fde_end.get(s) != e:
            raise ValueError(f'{w["id"]} is not a complete FDE')
        if overlaps(occ, s, e):
            raise ValueError(f'{w["id"]} overlaps research/byte-windows.json')
        if w['relocations'] != {'path': f'{REL}/windows.json', 'pointer': ['relocations', i]}:
            raise ValueError(f'{w["id"]} relocation pointer mismatch')
        src = w['source']
        body = bodies[src['offset']:src['offset'] + (e - s)]
        if len(body) != e - s or sha(body) != src['body_sha256'] or src['path'] != f'{REL}/bodies.bin':
            raise ValueError(f'{w["id"]} body mismatch')
        if rebuilt is not None and src['body_sha256'] not in rebuilt:
            raise ValueError(f'{w["id"]} body not reproduced by rebuild')
        tgt = tbytes(data, text, s, e)
        if sha(tgt) != w['target_body_sha256']:
            raise ValueError(f'{w["id"]} target digest mismatch')
        rels = doc['relocations'][i]
        masked = {k for r in rels for k in range(r['offset'], r['offset'] + 4)}
        if len(body) < MIN_BYTES or len(body) - len(masked) < MIN_UNMASKED:
            raise ValueError(f'{w["id"]} below size/mask gate')
        res = compare(body, tgt, rels)
        if not res['relocation_qualified'] or res['raw_equal_bytes'] != doc['records'][i]['raw_equal_bytes']:
            raise ValueError(f'{w["id"]} compare failed')
        total += e - s
        raw += res['raw_equal_bytes']
    if total != sm['bytes'] or raw != sm['raw_equal_bytes']:
        raise ValueError('aggregate mismatch')
    if not quiet:
        print(f'PASS: {len(ws)}/{len(ws)} complete-FDE windows relocation-qualified, {total} B '
              f'({raw}/{total} raw-equal), 0 non-relocation diffs, 0 overlaps, rebuild={do_rebuild}')
    return len(ws), total, raw


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--generate', metavar='DEPS_DIR')
    ap.add_argument('--verify', action='store_true')
    ap.add_argument('--rebuild', action='store_true')
    a = ap.parse_args()
    if a.generate:
        generate(a.generate)
    else:
        try:
            verify(a.rebuild)
        except ValueError as exc:
            raise SystemExit(f'FAIL: {exc}')


if __name__ == '__main__':
    main()
