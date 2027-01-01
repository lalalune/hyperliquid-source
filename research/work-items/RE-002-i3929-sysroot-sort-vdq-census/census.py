#!/usr/bin/env python3
"""RE-002 (#3929): Unmatched Rust 1.95.0 core::slice::sort, VecDeque, and RawVec FDE census.

--generate BUILD_ROOT : parse post-ThinLTO .rcgu.o objects under BUILD_ROOT/{sort_vdq,sort_key,sort_extra},
                        match unmodified rustc 1.95.0 core/alloc/std generics against uncovered node #115
                        complete .eh_frame .text FDEs, and write bodies.bin, census.json, and optional delta JSON.
--verify              : re-verify committed bodies.bin and census.json against artifacts/node/115/hl-node.
--rebuild             : with --verify, rebuild the 3 zero-dependency modules offline via build.sh and prove
                        every committed body in bodies.bin is reproduced bit-for-bit.
"""
import argparse
import bisect
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

def _load_sharded_registry(root_path, reg_path="research/byte-windows.json"):
    import sys as _sys
    from pathlib import Path as _Path
    _root = _Path(root_path).resolve()
    _tools = str(_root / "tools")
    if _tools not in _sys.path:
        _sys.path.insert(0, _tools)
    import byte_progress as _bp
    return _bp.load_registry(_root, reg_path)


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
TARGET = 'artifacts/node/115/hl-node'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
WINDOW_PREFIX = 'node115-i3929-sv-'
MODULES = ('sort_vdq', 'sort_key', 'sort_extra')
HARNESS_NAMES = ('hl_sysroot_b2_lib', 'hl_sysroot_b2_bin')
MIN_BYTES = 64
MIN_UNMASKED_BYTES = 48
DEPENDENCY = {'alloc': 'rust-alloc', 'core': 'rust-core', 'std': 'rust-std'}
TOOLCHAIN = 'rustc 1.95.0 (59807616e 2026-04-14)'
PROFILE = (
    'x86_64-unknown-linux-gnu, edition=2021, opt-level=3, overflow-checks=yes, '
    'lto=thin, codegen-units=16, zero external crates, #![forbid(unsafe_code)], offline'
)
BOUNDARY_BASIS = (
    'Complete .eh_frame .text FDE matched to an unmodified rustc 1.95.0 sysroot generic '
    'rebuilt offline with zero external crates (ThinLTO, overflow-checks=yes) and verified '
    'under PIE .data.rel.ro Location gate'
)

sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def legacy_path(sym: str):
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
    for a, b in (
        ('$LT$', '<'), ('$GT$', '>'), ('$C$', ','), ('$u20$', ' '), ('$RF$', '&'),
        ('$BP$', '*'), ('$u5b$', '['), ('$u5d$', ']'), ('$u3b$', ';'), ('$u7b$', '{'),
        ('$u7d$', '}'), ('$LP$', '('), ('$RP$', ')'), ('$u27$', "'"), ('..', '::'),
    ):
        part = part.replace(a, b)
    return part[1:] if part.startswith('_<') else part


def demangle(sym: str) -> str:
    parts = legacy_path(sym)
    return '::'.join(decode(p) for p in parts) if parts else sym


def classify_symbol(sym: str):
    parts = legacy_path(sym)
    if not parts:
        return None
    text = demangle(sym)
    head = decode(parts[0])
    owner = head[1:].split('::', 1)[0].lstrip('&*') if head.startswith('<') else head
    if owner == 'core' and len(parts) >= 3 and parts[1] == 'ptr' and parts[2].startswith('drop_in_place'):
        inner = decode(parts[2])[len('drop_in_place<'):]
        owner = inner.split('::', 1)[0].lstrip('&*')
        if owner not in ('alloc', 'std'):
            return None
    if owner not in DEPENDENCY or owner in HARNESS_NAMES:
        return None
    if any(h in text for h in HARNESS_NAMES):
        return None
    if '{{closure}}' in text or 'closure' in text:
        return None
    return DEPENDENCY[owner], owner


def object_functions(obj: bytes):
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
        rels = []
        rsh = rela_by_sec.get(sec_i)
        if rsh is not None:
            for pos in range(rsh[4], rsh[4] + rsh[5], 24):
                r_off, r_info, r_add = struct.unpack_from('<QQq', obj, pos)
                rels.append((r_off, r_info & 0xffffffff, r_add))
        yield names, obj[sh[4]:sh[4] + sh[5]], rels


def load_target():
    node = (ROOT / TARGET).read_bytes()
    if sha(node) != TARGET_SHA256:
        raise ValueError('Target binary SHA-256 mismatch')
    secs = {s['name']: s for s in sections(node)}
    text, rodata, relro, rela = secs['.text'], secs['.rodata'], secs['.data.rel.ro'], secs['.rela.dyn']
    shift = text['offset'] - text['address']
    frames = {f['start']: f['end'] for f in fde_extents(node)[1] if f['section'] == '.text'}

    loc_by_va = {}
    relro_lo, relro_hi = relro['address'], relro['address'] + relro['size']
    ro_lo, ro_hi = rodata['address'], rodata['address'] + rodata['size']
    for p in range(rela['offset'], rela['offset'] + rela['size'], 24):
        va, info, addend = struct.unpack_from('<QQq', node, p)
        if (info & 0xffffffff) != 8:
            continue
        if relro_lo <= va <= relro_hi - 24 and ro_lo <= addend < ro_hi:
            off = relro['offset'] + (va - relro_lo)
            _ptr, flen, line, col = struct.unpack_from('<QQII', node, off)
            if 5 <= flen <= 240 and 1 <= line <= 50000 and 1 <= col <= 500:
                soff = rodata['offset'] + (addend - ro_lo)
                if soff + flen <= len(node):
                    raw = node[soff:soff + flen]
                    if raw.endswith(b'.rs') and all(32 <= b < 127 for b in raw):
                        loc_by_va[va] = raw.decode('ascii')
    return node, shift, frames, loc_by_va


def check_location_gate(start, tgt, rels, loc_by_va):
    """Return (ok, matched_locations). Any non-sysroot Location reference fails closed."""
    locs = []
    for r in rels:
        if r['kind'] in (2, 9, 41, 42):
            pos = r['offset']
            disp = struct.unpack_from('<i', tgt, pos)[0]
            tva = start + pos + disp - r['addend']
            if tva in loc_by_va:
                fpath = loc_by_va[tva]
                locs.append(fpath)
                if not fpath.startswith('/rustc/59807616e'):
                    return False, locs
    return True, sorted(set(locs))


def existing_intervals():
    reg = _load_sharded_registry(ROOT)
    ivs = sorted(
        (w['start'], w['end'])
        for w in reg['windows']
        if w.get('target') == 'node115' and not w['id'].startswith(WINDOW_PREFIX)
    )
    merged = []
    for s, e in ivs:
        if merged and s < merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], e))
        else:
            merged.append((s, e))
    return merged


def overlaps(merged, s, e):
    i = bisect.bisect_right(merged, (s, 1 << 60))
    if i > 0 and merged[i - 1][1] > s:
        return True
    if i < len(merged) and merged[i][0] < e:
        return True
    return False


def collect_templates(build_root: Path):
    templates = {}
    for mod in MODULES:
        mod_dir = build_root / mod
        objs = sorted(mod_dir.glob('*.rcgu.o'))
        if not objs:
            raise ValueError(f'No .rcgu.o objects in {mod_dir}')
        for obj_p in objs:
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
                    templates[key] = {
                        'module': mod,
                        'symbol': re.sub(r'\.llvm\.\d+$', '', sym),
                        'demangled': demangle(sym),
                        'dependency': dep,
                        'crate': crate,
                        'body': body,
                        'relocations': rel_dicts,
                        'masked': masked,
                    }
    return templates


def generate(build_root: Path, delta_out: Path = None):
    node, shift, frames, loc_by_va = load_target()
    merged = existing_intervals()
    unmatched_by_len = defaultdict(list)
    for s, e in sorted(frames.items()):
        if e - s >= MIN_BYTES and not overlaps(merged, s, e):
            unmatched_by_len[e - s].append((s, e))

    templates = collect_templates(build_root)
    hits = {}
    rejected_loc = 0
    for tmpl in templates.values():
        body = tmpl['body']
        n = len(body)
        if n not in unmatched_by_len:
            continue
        masked = tmpl['masked']
        pts = [i for i in range(n) if i not in masked]
        probe = pts[:12] + pts[-4:]
        for s, e in unmatched_by_len[n]:
            if s in hits:
                continue
            tgt = node[s + shift:e + shift]
            if not all(tgt[i] == body[i] for i in probe):
                continue
            res = compare(body, tgt, tmpl['relocations'])
            if not res['relocation_qualified']:
                continue
            loc_ok, locs = check_location_gate(s, tgt, tmpl['relocations'], loc_by_va)
            if not loc_ok:
                rejected_loc += 1
                continue
            hits[s] = (e, tmpl, res, sha(tgt), locs)

    # Deduplicate compiled bodies in bodies.bin
    bodies_buf = bytearray()
    body_offsets = {}
    records = []
    windows = []
    by_dep = defaultdict(lambda: {'windows': 0, 'bytes': 0, 'raw_equal_bytes': 0})
    by_mod = Counter()
    by_fam = defaultdict(lambda: {'windows': 0, 'bytes': 0})

    for idx, s in enumerate(sorted(hits)):
        e, tmpl, res, tgt_sha, locs = hits[s]
        body = tmpl['body']
        bsha = sha(body)
        if bsha not in body_offsets:
            body_offsets[bsha] = len(bodies_buf)
            bodies_buf.extend(body)
        off = body_offsets[bsha]
        wid = f'{WINDOW_PREFIX}{s:x}'
        dm = tmpl['demangled']
        label = f"{tmpl['crate']} (rustc-1.95.0) {dm}"
        rec = {
            'id': wid,
            'start': s,
            'end': e,
            'bytes': e - s,
            'dependency': tmpl['dependency'],
            'crate': tmpl['crate'],
            'module': tmpl['module'],
            'symbol': tmpl['symbol'],
            'demangled': dm,
            'source_offset': off,
            'source_body_sha256': bsha,
            'target_body_sha256': tgt_sha,
            'raw_equal': res['raw_equal'],
            'raw_equal_bytes': res['raw_equal_bytes'],
            'relocation_bytes': res['relocation_bytes'],
            'locations': locs,
            'relocations': tmpl['relocations'],
        }
        records.append(rec)
        win = {
            'id': wid,
            'label': label,
            'component': 'foundation',
            'dependency': tmpl['dependency'],
            'target': 'node115',
            'start': s,
            'end': e,
            'target_body_sha256': tgt_sha,
            'source': {
                'path': f'{REL}/bodies.bin',
                'encoding': 'binary',
                'offset': off,
                'length': e - s,
                'body_sha256': bsha,
            },
            'source_kind': 'rustc 1.95.0 zero-dependency ThinLTO sysroot rebuild',
            'boundary_basis': BOUNDARY_BASIS,
            'evidence': f'{REL}/census.json',
            'relocations': (
                {'path': f'{REL}/census.json', 'pointer': ['records', idx, 'relocations']}
                if tmpl['relocations']
                else None
            ),
        }
        windows.append(win)
        by_dep[tmpl['dependency']]['windows'] += 1
        by_dep[tmpl['dependency']]['bytes'] += e - s
        by_dep[tmpl['dependency']]['raw_equal_bytes'] += res['raw_equal_bytes']
        by_mod[tmpl['module']] += 1
        fam = '::'.join(dm.split('::')[:4])
        by_fam[fam]['windows'] += 1
        by_fam[fam]['bytes'] += e - s

    bodies_bytes = bytes(bodies_buf)
    bodies_sha = sha(bodies_bytes)
    total_bytes = sum(r['bytes'] for r in records)
    raw_equal_bytes = sum(r['raw_equal_bytes'] for r in records)
    raw_equal_windows = sum(1 for r in records if r['raw_equal'])
    loc_proven = sum(1 for r in records if r['locations'])

    doc = {
        'schema_version': 1,
        'issue': 3929,
        'target': {'path': TARGET, 'sha256': TARGET_SHA256},
        'toolchain': TOOLCHAIN,
        'profile': PROFILE,
        'window_prefix': WINDOW_PREFIX,
        'summary': {
            'windows': len(records),
            'bytes': total_bytes,
            'raw_equal_bytes': raw_equal_bytes,
            'raw_equal_windows': raw_equal_windows,
            'location_proven_windows': loc_proven,
            'rejected_non_sysroot_locations': rejected_loc,
            'unique_bodies': len(body_offsets),
            'bodies_bin_bytes': len(bodies_bytes),
            'bodies_bin_sha256': bodies_sha,
            'by_dependency': dict(sorted(by_dep.items())),
            'by_module': dict(sorted(by_mod.items())),
            'by_family': dict(sorted(by_fam.items(), key=lambda x: -x[1]['bytes'])),
        },
        'records': records,
        'windows': windows,
    }
    census_bytes = (json.dumps(doc, indent=2, sort_keys=True) + '\n').encode('utf-8')
    (HERE / 'bodies.bin').write_bytes(bodies_bytes)
    (HERE / 'census.json').write_bytes(census_bytes)
    census_sha = sha(census_bytes)
    if delta_out is not None:
        delta = {
            'schema_version': 1,
            'issue': 3929,
            'packet': REL,
            'target_sha256': TARGET_SHA256,
            'evidence_sha256': {
                f'{REL}/bodies.bin': bodies_sha,
                f'{REL}/census.json': census_sha,
            },
            'windows': windows,
        }
        delta_out.parent.mkdir(parents=True, exist_ok=True)
        delta_out.write_text(json.dumps(delta, indent=2, sort_keys=True) + '\n', encoding='utf-8')
    print(
        f'GENERATED: {len(records)} FDEs, {total_bytes:,} B ({raw_equal_bytes:,} raw-equal, '
        f'{raw_equal_windows} full, {loc_proven} Location-proven, {len(body_offsets)} unique bodies, '
        f'rejected_non_sysroot_loc={rejected_loc})'
    )
    print(json.dumps(doc['summary'], indent=2, sort_keys=True))


def verify(rebuild=False, rebuild_dir: Path = None):
    doc = json.loads((HERE / 'census.json').read_text(encoding='utf-8'))
    bodies = (HERE / 'bodies.bin').read_bytes()
    if doc['target']['sha256'] != TARGET_SHA256:
        raise ValueError('Wrong target sha256')
    if sha(bodies) != doc['summary']['bodies_bin_sha256']:
        raise ValueError('bodies.bin sha256 mismatch')

    node, shift, frames, loc_by_va = load_target()
    merged = existing_intervals()

    rebuilt_by_mod = None
    if rebuild:
        if rebuild_dir is not None:
            rebuild_dir.mkdir(parents=True, exist_ok=True)
            subprocess.run([str(HERE / 'build.sh'), str(rebuild_dir)], check=True)
            tmpls = collect_templates(rebuild_dir)
        else:
            with tempfile.TemporaryDirectory(prefix='hl-sv-rebuild-') as tmp:
                tp = Path(tmp)
                subprocess.run([str(HERE / 'build.sh'), str(tp)], check=True)
                tmpls = collect_templates(tp)
        rebuilt_by_mod = {(t['module'], sha(t['body'])) for t in tmpls.values()}

    prev_end = -1
    total_b = raw_b = 0
    for idx, (r, w) in enumerate(zip(doc['records'], doc['windows'], strict=True)):
        s, e = r['start'], r['end']
        if frames.get(s) != e:
            raise ValueError(f'FDE extent mismatch at {s:#x}')
        if s < prev_end:
            raise ValueError(f'Internal overlap at {s:#x}')
        prev_end = e
        if overlaps(merged, s, e) and (s, e) not in set(merged):
            raise ValueError(f'Overlap with research/byte-windows.json at {s:#x}')
        if w['id'] != f'{WINDOW_PREFIX}{s:x}' or w['component'] != 'foundation' or w['dependency'] not in DEPENDENCY.values():
            raise ValueError(f'Invalid window attribution at {s:#x}')
        if classify_symbol(r['symbol']) is None:
            raise ValueError(f'Symbol rejected by classify_symbol: {r["symbol"]}')
        src = bodies[r['source_offset']:r['source_offset'] + (e - s)]
        tgt = node[s + shift:e + shift]
        if sha(src) != r['source_body_sha256'] or sha(tgt) != r['target_body_sha256']:
            raise ValueError(f'Digest mismatch at {s:#x}')
        if rebuilt_by_mod is not None and (r['module'], r['source_body_sha256']) not in rebuilt_by_mod:
            raise ValueError(f'Body not reproduced by offline rebuild at {s:#x}')
        res = compare(src, tgt, r['relocations'])
        if not res['relocation_qualified'] or res['raw_equal_bytes'] != r['raw_equal_bytes']:
            raise ValueError(f'Comparison mismatch at {s:#x}')
        loc_ok, locs = check_location_gate(s, tgt, r['relocations'], loc_by_va)
        if not loc_ok or locs != r['locations']:
            raise ValueError(f'Location gate failed at {s:#x}')
        total_b += e - s
        raw_b += res['raw_equal_bytes']

    if (len(doc['records']), total_b, raw_b) != (
        doc['summary']['windows'], doc['summary']['bytes'], doc['summary']['raw_equal_bytes']
    ):
        raise ValueError('Summary totals mismatch')
    print(
        f'VERIFIED: {len(doc["records"])} FDEs, {total_b:,} B ({raw_b:,} raw-equal), '
        f'0 overlaps, 0 first-party leaks' + (' (offline rebuild reproduced 100%)' if rebuild else '')
    )
    return len(doc['records']), total_b, raw_b


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--generate', type=Path)
    p.add_argument('--delta-out', type=Path)
    p.add_argument('--verify', action='store_true')
    p.add_argument('--rebuild', action='store_true')
    p.add_argument('--rebuild-dir', type=Path)
    args = p.parse_args()
    if args.generate:
        generate(args.generate, args.delta_out)
    if args.verify:
        verify(rebuild=args.rebuild, rebuild_dir=args.rebuild_dir)


if __name__ == '__main__':
    main()
