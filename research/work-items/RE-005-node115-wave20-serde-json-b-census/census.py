#!/usr/bin/env python3
"""RE-005 Wave-20 serde_json-b census for node #115.

Matches complete `.eh_frame` `.text` FDEs of Linux x86-64 node #115
(`artifacts/node/115/hl-node`, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301) against
functions compiled from the independently authored MIT harness in `harness/`
(crates.io serde_json 1.0.154 `raw_value`, serde 1.0.229 / serde_core 1.0.229,
tikv-jemallocator 0.6.0; rustc 1.95.0, opt-level=3, overflow-checks, lto=thin).

Only functions whose owning crate is serde_json or serde_core are admitted
(dependency `vendored-crates`, component `foundation`, zero first-party
credit).  Every window is a whole FDE, relocation-qualified by
tools/byte_progress.py::compare (SHT_RELA kind/addend fields masked, zero
non-relocation differences, no normalization).

  python3 census.py --generate DEPS_DIR   # rebuild windows.json + bodies.bin
  python3 census.py --verify [--rebuild]  # re-derive and check every window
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
WINDOW_PREFIX = 'node115-w20-serde-json-b-'
WORK_ITEM = 'RE-005-node115-wave20-serde-json-b-census'
BUCKET_LIST = 'work/wave20/serde-json-b.json'
HARNESS = HERE / 'harness'
BIN_CRATE = 'hl_node115_sjb_bin'
MIN_BYTES = 48
MIN_UNMASKED_BYTES = 24
CRATES = {
    'serde_json': ('serde_json', '1.0.154', 'MIT OR Apache-2.0'),
    'serde_core': ('serde_core', '1.0.229', 'MIT OR Apache-2.0'),
}
WINDOW_KEYS = {'id', 'label', 'component', 'target', 'start', 'end', 'target_body_sha256', 'source',
               'source_kind', 'boundary_basis', 'evidence', 'relocations', 'dependency'}
BOUNDARY = ('Complete .eh_frame .text FDE matched to a whole function section of a rustc 1.95.0 '
            'ThinLTO rebuild of crates.io serde_json 1.0.154 / serde_core 1.0.229 generic code')

sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402
from byte_progress import compare  # noqa: E402


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def owner_crate(sym: str):
    """Crate that owns the function body named by a legacy-mangled symbol, or None."""
    if 'drop_in_place' in sym or 'hl_node115_sjb' in sym.split('$GT$')[0].split('$u20$as$u20$')[0]:
        return None
    m = re.match(r'^_ZN\d+_\$LT\$(?:\$RF\$(?:mut\$u20\$)?)?([A-Za-z0-9_]+)\.\.', sym)
    if m:
        first = m.group(1)
    else:
        m = re.match(r'^_ZN(\d+)([A-Za-z0-9_]+)', sym)
        if not m:
            return None
        first = m.group(2)[:int(m.group(1))]
    return first if first in CRATES else None


def object_functions(obj: bytes):
    """Yield (symbol names, body, [(offset, type, addend)]) for whole-section functions."""
    if obj[:4] != b'\x7fELF':
        return
    e_shoff = struct.unpack_from('<Q', obj, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from('<HHH', obj, 58)
    if e_shnum == 0:
        e_shnum = struct.unpack_from('<IIQQQQIIQQ', obj, e_shoff)[5]
    shs = [struct.unpack_from('<IIQQQQIIQQ', obj, e_shoff + i * e_shentsize) for i in range(e_shnum)]
    sym_sh = next(s for s in shs if s[1] == 2)
    str_sh = shs[sym_sh[6]]
    shndx = None
    for s in shs:
        if s[1] == 18:
            shndx = struct.unpack_from(f'<{s[5] // 4}I', obj, s[4])
    rela = {s[7]: s for s in shs if s[1] == 4}
    names = {}
    for i in range(sym_sh[5] // 24):
        st_name, st_info, _, st_shndx, st_value, st_size = struct.unpack_from('<IBBHQQ', obj, sym_sh[4] + i * 24)
        if st_size == 0 or (st_info & 0xf) != 2:
            continue
        sec = shndx[i] if st_shndx == 0xffff and shndx is not None else st_shndx
        if sec == 0 or sec >= e_shnum or st_value != 0 or st_size != shs[sec][5]:
            continue
        off = str_sh[4] + st_name
        names.setdefault(sec, []).append(obj[off:obj.index(b'\x00', off)].decode('utf-8', 'replace'))
    for sec, nm in names.items():
        sh = shs[sec]
        if not sh[2] & 0x4:
            continue
        rels = []
        if sec in rela:
            r = rela[sec]
            for pos in range(r[4], r[4] + r[5], 24):
                r_off, r_info, r_add = struct.unpack_from('<QQq', obj, pos)
                rels.append((r_off, r_info & 0xffffffff, r_add))
        yield nm, obj[sh[4]:sh[4] + sh[5]], rels


def load_target():
    data = (ROOT / TARGET).read_bytes()
    if sha(data) != TARGET_SHA256:
        raise SystemExit('Target binary SHA-256 mismatch')
    secs = sections(data)
    text = next(s for s in secs if s['name'] == '.text')
    rodata = next(s for s in secs if s['name'] == '.rodata')
    drr = next(s for s in secs if s['name'] == '.data.rel.ro')
    reladyn = next(s for s in secs if s['name'] == '.rela.dyn')
    rel_map = {}
    for pos in range(reladyn['offset'], reladyn['offset'] + reladyn['size'], 24):
        r_off, r_info, r_add = struct.unpack_from('<QQq', data, pos)
        if (r_info & 0xffffffff) == 8:
            rel_map[r_off] = r_add
    ro_va, ro_off, ro_end = rodata['address'], rodata['offset'], rodata['address'] + rodata['size']
    dr_va, dr_off, dr_end = drr['address'], drr['offset'], drr['address'] + drr['size']
    loc_by_va = {}
    for va, ptr in rel_map.items():
        if dr_va <= va <= dr_end - 24 and ro_va <= ptr < ro_end:
            flen, line, col = struct.unpack_from('<QII', data, dr_off + (va - dr_va) + 8)
            if 6 <= flen <= 220 and 1 <= line <= 50000 and 1 <= col <= 500 and ptr + flen <= ro_end:
                raw = data[ro_off + (ptr - ro_va):ro_off + (ptr - ro_va) + flen]
                if raw.endswith(b'.rs') and all(32 <= b < 127 for b in raw):
                    loc_by_va[va] = f"{raw.decode('ascii')}:{line}"
    _, fdes, _ = fde_extents(data)
    fde_by_start = {f['start']: f['end'] for f in fdes if f['section'] == '.text'}
    return data, text, loc_by_va, fde_by_start


def fde_tsv():
    p = ROOT / 'work/index/node-115-fde.tsv'
    if not p.is_file():
        return None
    out = {}
    for line in p.read_text(encoding="utf-8").splitlines()[1:]:
        cols = line.split('\t')
        if len(cols) > 3 and cols[3] == '.text':
            out[int(cols[0], 16)] = int(cols[1], 16)
    return out


def locations(data, text, loc_by_va, start, rels):
    """Rodata panic Locations referenced by PC32 fields; None on first-party leakage."""
    t_va, t_off = text['address'], text['offset']
    out = []
    for r in rels:
        if r['kind'] != 2:
            continue
        disp = struct.unpack_from('<i', data, t_off + (start - t_va) + r['offset'])[0]
        loc = loc_by_va.get(start + r['offset'] + disp - r['addend'])
        if loc is not None:
            if '/home/ubuntu/hl/' in loc and 'z_vendor/' not in loc:
                return None
            out.append(loc.split('code_Mainnet/')[-1])
    return sorted(set(out))


def occupied():
    bw = json.loads((ROOT / 'research/byte-windows.json').read_text(encoding="utf-8"))
    iv = sorted((w['start'], w['end']) for w in bw['windows'] if w['target'] == 'node115'
                and not w['id'].startswith(WAVE20_PREFIX))
    return iv, [s for s, _ in iv]


def overlaps(iv, starts, s, e):
    i = bisect.bisect_right(starts, s) - 1
    if i >= 0 and iv[i][1] > s:
        return True
    return i + 1 < len(iv) and iv[i + 1][0] < e


def templates(deps: Path):
    objs = sorted(deps.glob(f'{BIN_CRATE}-*.rcgu.o'))
    if not objs:
        raise SystemExit(f'No {BIN_CRATE} objects in {deps}')
    out = {}
    for p in objs:
        for names, body, rels in object_functions(p.read_bytes()):
            sym = next((n for n in names if owner_crate(n)), None)
            if sym is None or len(body) < MIN_BYTES:
                continue
            if any(t not in (2, 4, 9, 41, 42) for _, t, _ in rels):
                continue
            rd = sorted(({'offset': o, 'width': 4, 'kind': t, 'addend': a} for o, t, a in rels),
                        key=lambda r: r['offset'])
            masked = {k for r in rd for k in range(r['offset'], r['offset'] + 4)}
            if len(body) - len(masked) < MIN_UNMASKED_BYTES:
                continue
            key = (body, tuple((r['offset'], r['kind'], r['addend']) for r in rd))
            if key not in out or sym < out[key]['symbol']:
                out[key] = {'symbol': re.sub(r'\.llvm\.\d+$', '', sym), 'body': body, 'relocations': rd,
                            'crate': owner_crate(sym)}
    return list(out.values())


def demangle_short(sym: str) -> str:
    """Minimal Rust legacy (_ZN...E) demangler, hash segment dropped."""
    if not sym.startswith('_ZN'):
        return sym
    i, parts = 3, []
    while i < len(sym) and sym[i].isdigit():
        j = i
        while sym[j].isdigit():
            j += 1
        n = int(sym[i:j])
        parts.append(sym[j:j + n])
        i = j + n
    if parts and re.fullmatch(r'h[0-9a-f]{16}', parts[-1]):
        parts.pop()
    out = '::'.join(parts)
    for a_, b_ in (('$LT$', '<'), ('$GT$', '>'), ('$u20$', ' '), ('$C$', ','), ('$RF$', '&'),
                   ('$BP$', '*'), ('$u5b$', '['), ('$u5d$', ']'), ('$u7b$', '{'), ('$u7d$', '}'),
                   ('$u3b$', ';'), ('$u27$', "'"), ('$u2b$', '+'), ('$u22$', '"'), ('..', '::')):
        out = out.replace(a_, b_)
    return out.replace('::_<', '::<').lstrip('_')


def generate(deps: Path):
    data, text, loc_by_va, fde_by_start = load_target()
    t_va, t_off = text['address'], text['offset']
    iv, starts = occupied()
    bucket = {int(f['start'], 16) for f in json.loads((ROOT / BUCKET_LIST).read_text(encoding="utf-8"))['fdes']} \
        if (ROOT / BUCKET_LIST).is_file() else set()
    by_len = {}
    for s, e in fde_by_start.items():
        if e - s >= MIN_BYTES and not overlaps(iv, starts, s, e):
            by_len.setdefault(e - s, []).append((s, e))
    best = {}
    for tpl in templates(deps):
        body, rd = tpl['body'], tpl['relocations']
        masked = {k for r in rd for k in range(r['offset'], r['offset'] + 4)}
        probe = [(i, body[i]) for i in range(len(body)) if i not in masked][:24]
        for s, e in by_len.get(len(body), ()):
            tgt = data[t_off + s - t_va:t_off + e - t_va]
            if any(tgt[i] != b for i, b in probe):
                continue
            res = compare(body, tgt, rd)
            if not res['relocation_qualified']:
                continue
            locs = locations(data, text, loc_by_va, s, rd)
            if locs is None:
                continue
            cand = (res['raw_equal_bytes'], tpl['symbol'])
            if s not in best or cand > (best[s][1]['raw_equal_bytes'], best[s][0]['symbol']):
                best[s] = (tpl, res, locs, e)
    rows = sorted(best.items())
    for (s0, v0), (s1, _) in zip(rows, rows[1:]):
        if s1 < v0[3]:
            raise SystemExit(f'Internal overlap at {s1:#x}')
    bodies = bytearray()
    body_off, reloc_index, reloc_records = {}, {}, []
    windows, details = [], []
    for s, (tpl, res, locs, e) in rows:
        body = tpl['body']
        bsha = sha(body)
        if bsha not in body_off:
            body_off[bsha] = len(bodies)
            bodies.extend(body)
        rkey = (bsha, json.dumps(tpl['relocations'], sort_keys=True))
        if rkey not in reloc_index:
            reloc_index[rkey] = len(reloc_records)
            reloc_records.append(tpl['relocations'])
        crate, ver, lic = CRATES[tpl['crate']]
        short = demangle_short(tpl['symbol'])
        windows.append({
            'id': f'{WINDOW_PREFIX}{s:x}',
            'label': f'{crate} {ver}: {short}',
            'component': 'foundation',
            'target': 'node115',
            'start': s,
            'end': e,
            'target_body_sha256': sha(data[t_off + s - t_va:t_off + e - t_va]),
            'source': {'path': f'{REL}/bodies.bin', 'encoding': 'binary', 'offset': body_off[bsha],
                       'body_sha256': bsha},
            'source_kind': 'published-crate rebuild',
            'boundary_basis': BOUNDARY,
            'evidence': f'{REL}/windows.json',
            'relocations': {'path': f'{REL}/windows.json',
                            'pointer': ['relocation_records', reloc_index[rkey]]},
            'dependency': 'vendored-crates',
        })
        details.append({'id': windows[-1]['id'], 'crate': crate, 'crate_version': ver, 'license': lic,
                        'source_symbol': tpl['symbol'], 'bytes': e - s,
                        'raw_equal_bytes': res['raw_equal_bytes'],
                        'relocation_bytes': res['relocation_bytes'],
                        'locations': locs, 'in_bucket': s in bucket})
    summary = summarize(windows, details)
    doc = {
        'schema_version': 1,
        'work_item': WORK_ITEM,
        'target_binary': {'path': TARGET, 'sha256': TARGET_SHA256},
        'toolchain': 'rustc 1.95.0 (59807616e 2026-04-14)',
        'profile': {'opt-level': 3, 'overflow-checks': True, 'lto': 'thin', 'RUSTFLAGS': '-C save-temps',
                    'target': 'x86_64-unknown-linux-gnu', 'cargo': '--release --offline --locked'},
        'normalization': 'none: only SHT_RELA PC32/PLT32/GOTPCREL(X) fields named in relocation_records are masked',
        'bodies_bin_sha256': sha(bytes(bodies)),
        'bodies_bin_bytes': len(bodies),
        'summary': summary,
        'windows': windows,
        'relocation_records': reloc_records,
        'window_details': details,
    }
    (HERE / 'bodies.bin').write_bytes(bytes(bodies))
    (HERE / 'windows.json').write_text(json.dumps(doc, indent=1) + '\n', encoding="utf-8")
    print(json.dumps(summary, indent=1))


def family(sym: str) -> str:
    """Trait::method (or path tail) of a demangled generic function, for the breakdown."""
    d = demangle_short(sym)
    method = d.split('::')[-1]
    m = re.search(r' as serde_core::(?:ser|de)::(\w+)>', d)
    if m:
        return f'{m.group(1)}::{method}'
    m = re.search(r'([A-Za-z_]+)(?:<[^<>]*>)?::([a-z_]+)$', re.sub(r'<impl [^>]*for ([A-Za-z_:]+)[^>]*>+', r'\1', d))
    return f'{m.group(1)}::{m.group(2)}' if m else method


def summarize(windows, details):
    by_family = Counter()
    by_family_b = Counter()
    by_crate = Counter()
    by_crate_b = Counter()
    for w, d in zip(windows, details):
        f = f"{d['crate']}::{family(d['source_symbol'])}/{d['bytes']}"
        by_family[f] += 1
        by_family_b[f] += d['bytes']
        by_crate[d['crate']] += 1
        by_crate_b[d['crate']] += d['bytes']
    total = sum(d['bytes'] for d in details)
    return {
        'windows': len(windows),
        'bytes': total,
        'raw_equal_bytes': sum(d['raw_equal_bytes'] for d in details),
        'relocation_bytes': sum(d['relocation_bytes'] for d in details),
        'raw_equal_windows': sum(d['raw_equal_bytes'] == d['bytes'] for d in details),
        'normalized_windows': 0,
        'bucket_windows': sum(d['in_bucket'] for d in details),
        'bucket_bytes': sum(d['bytes'] for d in details if d['in_bucket']),
        'location_proven_windows': sum(bool(d['locations']) for d in details),
        'unique_bodies': len({w['source']['body_sha256'] for w in windows}),
        'by_crate': {k: {'windows': by_crate[k], 'bytes': by_crate_b[k]} for k in sorted(by_crate)},
        'by_family': {k: {'windows': by_family[k], 'bytes': by_family_b[k]}
                      for k in sorted(by_family, key=lambda k: -by_family_b[k])},
    }


def rebuild(target_dir: Path) -> Path:
    env = dict(os.environ)
    env['RUSTFLAGS'] = '-C save-temps'
    env['CARGO_TARGET_DIR'] = str(target_dir)
    env.setdefault('CARGO_BUILD_JOBS', '2')
    subprocess.run(['cargo', '+1.95.0', 'build', '--manifest-path', str(HARNESS / 'Cargo.toml'), '--release',
                    '--target', 'x86_64-unknown-linux-gnu', '--offline', '--locked'], env=env, check=True)
    return target_dir / 'x86_64-unknown-linux-gnu/release/deps'


def verify(do_rebuild: bool = False, target_dir: Path = None, doc=None, bodies=None):
    data, text, loc_by_va, fde_by_start = load_target()
    t_va, t_off = text['address'], text['offset']
    tsv = fde_tsv()
    iv, starts = occupied()
    doc = doc if doc is not None else json.loads((HERE / 'windows.json').read_text(encoding="utf-8"))
    bodies = bodies if bodies is not None else (HERE / 'bodies.bin').read_bytes()
    if sha(bodies) != doc['bodies_bin_sha256'] or len(bodies) != doc['bodies_bin_bytes']:
        raise SystemExit('bodies.bin SHA-256/size mismatch')
    if doc['target_binary']['sha256'] != TARGET_SHA256:
        raise SystemExit('Packet bound to another target digest')
    windows, details, records = doc['windows'], doc['window_details'], doc['relocation_records']
    if len(windows) != len(details):
        raise SystemExit('windows/window_details length mismatch')
    rebuilt = None
    if do_rebuild:
        if target_dir is None:
            with tempfile.TemporaryDirectory(prefix='w20-sjb-') as td:
                rebuilt = {sha(t['body']) for t in templates(rebuild(Path(td)))}
        else:
            rebuilt = {sha(t['body']) for t in templates(rebuild(target_dir))}
    prev_end, seen = -1, set()
    for i, (w, d) in enumerate(zip(windows, details)):
        wid = w['id']
        if set(w) != WINDOW_KEYS:
            raise SystemExit(f'{wid}: keys differ from the byte-window schema')
        if not wid.startswith(WINDOW_PREFIX) or wid in seen or d['id'] != wid:
            raise SystemExit(f'{wid}: bad or duplicate id')
        seen.add(wid)
        if (w['target'], w['component'], w['dependency'], w['source_kind']) != \
                ('node115', 'foundation', 'vendored-crates', 'published-crate rebuild'):
            raise SystemExit(f'{wid}: attribution must be dependency-only')
        if owner_crate(d['source_symbol']) != d['crate'] or d['crate'] not in CRATES:
            raise SystemExit(f'{wid}: source symbol is not serde_json/serde_core-owned')
        s, e = w['start'], w['end']
        if type(s) is not int or type(e) is not int or s < prev_end:
            raise SystemExit(f'{wid}: unsorted/overlapping windows')
        prev_end = e
        if fde_by_start.get(s) != e or (tsv is not None and tsv.get(s) != e):
            raise SystemExit(f'{wid}: not a complete .eh_frame .text FDE')
        if overlaps(iv, starts, s, e):
            raise SystemExit(f'{wid}: overlaps research/byte-windows.json')
        src = w['source']
        if src['path'] != f'{REL}/bodies.bin' or src['encoding'] != 'binary':
            raise SystemExit(f'{wid}: bad source reference')
        body = bodies[src['offset']:src['offset'] + (e - s)]
        if len(body) != e - s or sha(body) != src['body_sha256']:
            raise SystemExit(f'{wid}: source body digest mismatch')
        if rebuilt is not None and src['body_sha256'] not in rebuilt:
            raise SystemExit(f'{wid}: rebuilt harness did not reproduce body')
        ptr = w['relocations']['pointer']
        if w['relocations']['path'] != f'{REL}/windows.json' or w['evidence'] != f'{REL}/windows.json' \
                or len(ptr) != 2 or ptr[0] != 'relocation_records':
            raise SystemExit(f'{wid}: bad relocation pointer')
        rels = records[ptr[1]]
        tgt = data[t_off + s - t_va:t_off + e - t_va]
        if sha(tgt) != w['target_body_sha256']:
            raise SystemExit(f'{wid}: target digest mismatch')
        masked = {k for r in rels for k in range(r['offset'], r['offset'] + r['width'])}
        if len(body) < MIN_BYTES or len(body) - len(masked) < MIN_UNMASKED_BYTES:
            raise SystemExit(f'{wid}: size/mask gate failed')
        res = compare(body, tgt, rels)
        if not res['relocation_qualified'] or res['raw_equal_bytes'] != d['raw_equal_bytes']:
            raise SystemExit(f'{wid}: byte_progress.compare is not relocation-qualified')
        locs = locations(data, text, loc_by_va, s, rels)
        if locs is None or locs != d['locations']:
            raise SystemExit(f'{wid}: Location gate failed')
    if summarize(windows, [{**d, 'in_bucket': d['in_bucket']} for d in details]) != doc['summary']:
        raise SystemExit('summary mismatch')
    sm = doc['summary']
    print(f"PASS: {sm['windows']:,} windows / {sm['bytes']:,} B relocation-qualified "
          f"({sm['raw_equal_bytes']:,} raw-equal B, {sm['raw_equal_windows']} raw-equal windows, "
          f"0 normalized), bucket {sm['bucket_windows']:,} / {sm['bucket_bytes']:,} B, rebuild={do_rebuild}")
    return sm


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--generate', type=Path, help='compiled harness deps dir')
    ap.add_argument('--verify', action='store_true')
    ap.add_argument('--rebuild', action='store_true', help='rebuild the harness offline during --verify')
    ap.add_argument('--target-dir', type=Path, help='cargo target dir for --rebuild (default: temp dir)')
    a = ap.parse_args()
    if a.generate:
        generate(a.generate)
    else:
        verify(a.rebuild, a.target_dir)


if __name__ == '__main__':
    main()
