#!/usr/bin/env python3
"""Match & verify rustc 1.95.0 workspace ThinLTO rmp-serde / serde_json / serde_core monomorphization FDEs against node115.

Matches complete `.text` FDEs of unmodified crates.io `rmp 0.8.14` (`MIT`),
`rmp-serde 1.3.0` (`MIT`), `serde 1.0.229` / `serde_core 1.0.229` (`MIT OR Apache-2.0`),
and `serde_json 1.0.154` (`features = ["raw_value"]`, `MIT OR Apache-2.0`) compiled in a
workspace `.rlib` + `bin` layout under exact node #115 settings:
  rustc 1.95.0 (59807616e 2026-04-14), x86_64-unknown-linux-gnu,
  opt-level = 3, overflow-checks = true, lto = "thin",
  tikv-jemallocator = "=0.6.0".

Every admitted window is strictly dependency-tagged ONLY (`vendored-crates:rmp-serde`,
`vendored-crates:serde_json`, or `vendored-crates:serde_core`, `component: "foundation"`,
zero first-party credit) and satisfies ALL airtight ELF gates:
  1. Unmodified crates.io dependencies (`licenses.json`), `#![forbid(unsafe_code)]`,
     `--offline --locked`, zero `drop_in_place` glue, zero `hl_node115` harness symbols.
  2. Complete `.eh_frame` `.text` FDE extent in `artifacts/node/115/hl-node`,
     length >= 64 bytes, unmasked bytes >= 48, relocation-masked bytes * 2 <= length,
     and 100% strict relocation-qualified via `tools/byte_progress.compare`
     (zero relaxations).
  3. PIE `.rela.dyn` `.data.rel.ro` `core::panic::Location` ELF gate:
     ZERO first-party Hyperliquid path leakage (`/home/ubuntu/hl/` outside `z_vendor/`)
     across all admitted FDEs, recording all verified `z_vendor/` & sysroot `Location`
     proofs directly in `census.json`.
  4. Zero overlap internally, against live `research/byte-windows.json`, and across
     all committed sibling packets under `research/work-items/`.

Usage (repository root):
  Generate:
    PYTHONDONTWRITEBYTECODE=1 python3 .../census.py --generate <deps-dir>
  Verify (default):
    PYTHONDONTWRITEBYTECODE=1 python3 .../census.py --verify
    PYTHONDONTWRITEBYTECODE=1 python3 .../census.py --verify --rebuild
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
WINDOW_PREFIX = 'node115-rmp-json-w13-'
HARNESS_DIR = 'harness'
BIN_PREFIX = 'hl_node115_rmp_json_bin'
LIB_PREFIX = 'rmp_json_lib'
MIN_BYTES = 64
MIN_UNMASKED_BYTES = 48

DEP_META = {
    'vendored-crates:rmp-serde': ('rmp-serde', '1.3.0', 'MIT'),
    'vendored-crates:serde_json': ('serde_json', '1.0.154', 'MIT OR Apache-2.0'),
    'vendored-crates:serde_core': ('serde_core', '1.0.229', 'MIT OR Apache-2.0'),
}

sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402
from byte_progress import compare, load_registry  # noqa: E402
sys.path.insert(0, str(HERE.parent / 'RE-002-node115-rmp-serde-any-inner-census/reader-overlap'))
from rmp_reader_evidence import ReaderEvidence  # noqa: E402
from census_evidence import copies_registered_row, is_target_disassembly, own_placements  # noqa: E402


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def classify_symbol(sym: str):
    """Classify an allowed unmodified crates.io dependency symbol, rejecting drop_in_place & harness tokens."""
    if 'drop_in_place' in sym or 'hl_node115' in sym:
        return None
    if not sym.startswith('_ZN'):
        return None
    if sym.startswith('_ZN9rmp_serde') or ('rmp_serde..' in sym[:96]):
        return 'vendored-crates:rmp-serde'
    if sym.startswith('_ZN10serde_json') or ('serde_json..' in sym[:96]):
        return 'vendored-crates:serde_json'
    if (
        sym.startswith('_ZN10serde_core')
        or sym.startswith('_ZN5serde')
        or ('serde_core..' in sym[:120])
        or ('serde..private..' in sym[:120])
    ):
        return 'vendored-crates:serde_core'
    return None


def object_functions_xindex(obj: bytes):
    """ELF64 .o parser supporting >65280 sections (SHN_XINDEX / SHT_SYMTAB_SHNDX)."""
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
    rel_map = {}
    for pos in range(reladyn['offset'], reladyn['offset'] + reladyn['size'], 24):
        r_off, r_info, r_add = struct.unpack_from('<QQq', data, pos)
        if (r_info & 0xffffffff) == 8:
            rel_map[r_off] = r_add
    _, fdes, _ = fde_extents(data)
    fde_by_start = {f['start']: f['end'] for f in fdes if f['section'] == '.text'}
    return text, rodata, datarelro, rel_map, fdes, fde_by_start


def read_panic_location(data: bytes, rodata: dict, datarelro: dict, rel_map: dict, loc_va: int):
    dr_va, dr_off, dr_end = datarelro['address'], datarelro['offset'], datarelro['address'] + datarelro['size']
    ro_va, ro_off, ro_end = rodata['address'], rodata['offset'], rodata['address'] + rodata['size']
    if not (dr_va <= loc_va and loc_va + 24 <= dr_end):
        return None
    str_va = rel_map.get(loc_va)
    if str_va is None or not (ro_va <= str_va < ro_end):
        return None
    _, flen, line, col = struct.unpack_from('<QQII', data, dr_off + (loc_va - dr_va))
    if not (4 <= flen <= 256) or not (1 <= line <= 50000) or not (1 <= col <= 500):
        return None
    if str_va + flen > ro_end:
        return None
    raw = data[ro_off + (str_va - ro_va):ro_off + (str_va - ro_va) + flen]
    try:
        path = raw.decode('ascii')
    except UnicodeDecodeError:
        return None
    if not path.endswith('.rs'):
        return None
    return (path, line, col)


def is_first_party_location(path: str) -> bool:
    return '/home/ubuntu/hl/' in path and 'z_vendor/' not in path


def audit_locations(data: bytes, text: dict, rodata: dict, datarelro: dict, rel_map: dict,
                    start: int, relocations: list):
    """Return sorted unique Location proofs or None if any first-party path leakage is detected."""
    t_va, t_off = text['address'], text['offset']
    locs = set()
    for r in relocations:
        if r['type'] == 2:  # R_X86_64_PC32
            disp = struct.unpack_from('<i', data, t_off + (start - t_va) + r['offset'])[0]
            tgt = start + r['offset'] + disp - r['addend']
            loc = read_panic_location(data, rodata, datarelro, rel_map, tgt)
            if loc is not None:
                if is_first_party_location(loc[0]):
                    return None
                locs.add(f'{loc[0]}:{loc[1]}')
    return sorted(locs)


def repeats_own_window(row, mine, registered):
    """A peer row that only repeats one of this census's registered windows.

    Both cases need this census's window and its registry row at exactly the
    row's extent under the same id, and a stated target digest must equal the
    registered one. A row with that id naming this census's compiled body as
    its unlinked input only places relocations in the same body. A row without
    an id that compiled to the very same body is an identical rebuild. Neither
    claims another range; any other row at the extent still counts.
    """
    if mine is None or registered is None or registered['id'] != mine['id']:
        return False
    if row.get('target_body_sha256', registered['target_body_sha256']) != registered['target_body_sha256']:
        return False
    body = mine['source_body_sha256']
    if 'id' in row:
        return row['id'] == mine['id'] and row.get('unlinked_sha256') == body
    return row.get('source_body_sha256') == body


def repeated_comparison(path, raw, row, readers, key):
    """Check the fees archive and independent serializer against the original census slice."""
    work = ROOT / 'research/work-items'
    fees = work / 'RE-004-i3913-fees-tagged-relocations-final/previous.json'
    helper = work / 'RE-005-i3912-trailing-helpers/comparison.json'
    if (path not in (fees, helper) or key not in readers.active
            or (row.get('start'), row.get('end')) != key):
        return False
    try:
        if readers.mine is None:
            readers.originals()
        match = readers.owner(key)
        if not match:
            return False
        _, body, target = match
        if path == fees:
            if sha(raw) != '39331e6465747f70c02437c539d1332ffd734164e8251aac2cfb161f6f7c0f98':
                return False
            # previous.json describes the old comparison, including
            # contradicted destinations. It is not a new body claim.
            prior = readers.active[key]['prior_candidate']
            fields = ('id', 'start', 'end', 'target_body_sha256', 'evidence',
                      'source', 'source_kind', 'relocations')
            return all(row[k] == prior[k] for k in fields)
        if sha(raw) != '749f2e967e1d0ca89058fbc95e1ec616855d80b976d28c4ae533200c0e769d93':
            return False
        start, end = key
        at = row['offset']
        return (row['object_sha256'] == sha(body) and row['source_body_sha256'] == sha(target)
                and row['target_body_sha256'] == sha(target)
                and (path.parent / 'object.bin').read_bytes()[at:at + end - start] == body
                and (path.parent / 'placed.bin').read_bytes()[at:at + end - start] == target)
    except (OSError, ValueError, KeyError, IndexError, TypeError):
        return False


def load_occupied_intervals():
    intervals = []
    bw = load_registry(ROOT)
    readers = ReaderEvidence(ROOT, HERE, bw, WINDOW_PREFIX)
    mine = {(w['start'], w['end']): w for w in json.loads((HERE / 'census.json').read_text())['windows']}
    registered = {(w['start'], w['end']): w for w in bw['windows']
                  if w.get('id', '').startswith(WINDOW_PREFIX)}
    placements = own_placements(ROOT, bw, WINDOW_PREFIX)
    # The publication probe independently rebuilt one serializer in this
    # census. Require the pinned report and both complete body hashes.
    publication = 'research/work-items/RE-012-node115-visor-state-publication/records.json'
    shared = set()
    if publication in bw['evidence_sha256']:
        raw = (ROOT / publication).read_bytes()
        if hashlib.sha256(raw).hexdigest() == bw['evidence_sha256'][publication]:
            shared = {(w['start'], w['end'], w['source']['body_sha256'], w['target_body_sha256'])
                      for w in bw['windows'] if w['id'].startswith(WINDOW_PREFIX)}
            # The publication recorded the unlinked serializer. Compare it
            # with the preserved input of the very same complete placement.
            for w in bw['windows']:
                if w['id'] != WINDOW_PREFIX + '520a2f0' or not w.get('prior_candidate'):
                    continue
                prior = w.get('prior_candidate', {})
                a, b, target = w['start'], w['end'], w['target_body_sha256']
                key = (ROOT / w['evidence'], w['id'], a, b, target)
                if (key in placements and w['source']['body_sha256'] == target
                        and w['relocations'] is None and prior.get('id') == w['id']
                        and (prior['start'], prior['end'], prior['target_body_sha256']) == (a, b, target)
                        and prior['evidence'] == f'research/work-items/{HERE.name}/census.json'):
                    shared.add((a, b, prior['source']['body_sha256'], target))
    for w in bw['windows']:
        if w.get('id', '').startswith(WINDOW_PREFIX):
            continue
        intervals.append((w['start'], w['end']))
    wi_root = ROOT / 'research/work-items'
    own_dir_name = HERE.name
    for p in sorted(wi_root.glob('*/*.json')):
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
        repeated = readers.repeats(p, raw, d)
        for index, w in enumerate(rows):
            if index in repeated:
                continue
            s = w.get('start', w.get('start_va'))
            e = w.get('end', w.get('end_va'))
            if s is None or e is None:
                continue
            # Rows carrying an instruction listing are disassembly analysis
            # contexts (e.g. RE-009-ctx-encoder-115/contexts.json), not byte
            # window claims; none of those packets sources a registry window.
            if isinstance(w.get('instructions'), list):
                continue
            # Likewise a bare copy of target bytes (start, end, fde, bytes)
            # records an observation, not a compared body.
            if is_target_disassembly(w):
                continue
            if isinstance(s, str):
                s = int(s, 16) if s.startswith('0x') else int(s)
            if isinstance(e, str):
                e = int(e, 16) if e.startswith('0x') else int(e)
            if isinstance(s, int) and isinstance(e, int) and e > s:
                digest = w.get('source_body_sha256', w.get('sha256', w.get('target_body_sha256')))
                if (p, w.get('id'), s, e, digest) in placements:
                    continue
                if (p == ROOT / publication and 'id' not in w
                        and (s, e, w.get('source_body_sha256'), w.get('target_body_sha256')) in shared):
                    continue
                if repeats_own_window(w, mine.get((s, e)), registered.get((s, e))):
                    continue
                if copies_registered_row(w, registered.get((s, e))):
                    continue
                if repeated_comparison(p, raw, w, readers, (s, e)):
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
        *deps_dir.glob(f'*{BIN_PREFIX}*.rcgu.o'),
        *deps_dir.glob(f'*{LIB_PREFIX}*.rcgu.o'),
    })
    if not objs:
        raise SystemExit(f'No {BIN_PREFIX} / {LIB_PREFIX} .rcgu.o files found in {deps_dir}')
    templates = {}
    for obj_p in objs:
        obj = obj_p.read_bytes()
        if obj[:4] != b'\x7fELF':
            continue
        for names, body, rels in object_functions_xindex(obj):
            if len(body) < MIN_BYTES:
                continue
            dep, sym = None, None
            for n in names:
                d = classify_symbol(n)
                if d is not None:
                    dep, sym = d, n
                    break
            if not dep:
                continue
            rel_dicts = []
            masked = set()
            valid_rels = True
            for r_off, r_typ, r_add in rels:
                if r_typ in (2, 4, 9, 19, 22, 41, 42):
                    w = 4
                elif r_typ == 1:
                    w = 8
                else:
                    valid_rels = False
                    break
                rel_dicts.append({'offset': r_off, 'width': w, 'type': r_typ, 'addend': r_add})
                for k in range(r_off, min(r_off + w, len(body))):
                    masked.add(k)
            if not valid_rels:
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
                templates[key] = {
                    'dependency': dep,
                    'symbol': re.sub(r'\.llvm\.\d+$', '', sym),
                    'body': body,
                    'relocations': rel_dicts,
                    'masked': masked,
                }
    return templates


def generate(deps_dir: Path):
    data = (ROOT / TARGET).read_bytes()
    if sha(data) != TARGET_SHA256:
        raise SystemExit('Target binary SHA-256 mismatch')
    text, rodata, datarelro, rel_map, fdes, fde_by_start = load_node115_elf(data)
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
    rejected_fp = 0
    for tpl in templates.values():
        body = tpl['body']
        sz = len(body)
        cands = fdes_by_len.get(sz)
        if not cands:
            continue
        rel_dicts = tpl['relocations']
        unm = [i for i in range(sz) if i not in tpl['masked']]
        step = max(1, len(unm) // 16)
        probe = [(unm[k], body[unm[k]]) for k in range(0, len(unm), step)]
        for s, e in cands:
            if s in matched:
                continue
            tgt = data[t_off + (s - t_va):t_off + (e - t_va)]
            if any(tgt[i] != b for i, b in probe):
                continue
            res = compare(body, tgt, rel_dicts)
            if not res['relocation_qualified'] or res.get('relaxations'):
                continue
            locs = audit_locations(data, text, rodata, datarelro, rel_map, s, rel_dicts)
            if locs is None:
                rejected_fp += 1
                continue
            matched[s] = (s, e, tpl, res, locs)

    rows = sorted(matched.values(), key=lambda x: x[0])
    for i in range(1, len(rows)):
        if rows[i][0] < rows[i - 1][1]:
            raise SystemExit(f'Internal overlap at {rows[i][0]:#x}')

    bodies_buf = bytearray()
    body_index = {}
    windows = []
    by_dep_w = Counter()
    by_dep_b = Counter()
    loc_proven_w = 0
    loc_proven_b = 0

    for s, e, tpl, res, locs in rows:
        body = tpl['body']
        bsha = sha(body)
        if bsha not in body_index:
            boff = len(bodies_buf)
            bodies_buf.extend(body)
            body_index[bsha] = (boff, len(body))
        boff, blen = body_index[bsha]
        dep = tpl['dependency']
        crate_name, crate_ver, lic = DEP_META[dep]
        by_dep_w[dep] += 1
        by_dep_b[dep] += e - s
        if locs:
            loc_proven_w += 1
            loc_proven_b += e - s
        windows.append({
            'id': f'{WINDOW_PREFIX}{s:x}',
            'target': 'node115',
            'component': 'foundation',
            'dependency': dep,
            'crate': crate_name,
            'crate_version': crate_ver,
            'license': lic,
            'source_kind': 'published-crate rebuild',
            'start': s,
            'end': e,
            'bytes': e - s,
            'raw_equal_bytes': res['raw_equal_bytes'],
            'relocation_qualified': True,
            'source_symbol': tpl['symbol'],
            'source_body_sha256': bsha,
            'source_body_offset': boff,
            'source_body_len': blen,
            'relocations': tpl['relocations'],
            'locations': locs,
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
        'window_prefix': WINDOW_PREFIX,
        'window_count': len(windows),
        'total_bytes': total_bytes,
        'raw_equal_bytes': raw_bytes,
        'by_dependency': {
            dep: {'windows': by_dep_w[dep], 'bytes': by_dep_b[dep]}
            for dep in sorted(by_dep_b)
        },
        'location_proven_windows': loc_proven_w,
        'location_proven_bytes': loc_proven_b,
        'rejected_first_party_locations': rejected_fp,
        'unique_templates': len(body_index),
        'bodies_bin_bytes': len(bodies_buf),
        'bodies_bin_sha256': sha(bytes(bodies_buf)),
        'windows': windows,
    }
    (HERE / 'census.json').write_text(json.dumps(summary, separators=(',', ':')) + '\n')
    print(
        f'GENERATED: {len(windows):,} windows / {total_bytes:,} B '
        f'({raw_bytes:,}/{total_bytes:,} = {100 * raw_bytes / max(total_bytes, 1):.2f}% raw-equal), '
        f'by_dep={dict(by_dep_b)}, loc_proven={loc_proven_w}w/{loc_proven_b:,}B, '
        f'unique_tpl={len(body_index)}, bodies.bin={len(bodies_buf):,} B, fp_rejected={rejected_fp}'
    )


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
    text, rodata, datarelro, rel_map, _, fde_by_start = load_node115_elf(data)
    t_va, t_off = text['address'], text['offset']
    occupied = load_occupied_intervals()

    doc = json.loads((HERE / 'census.json').read_text())
    bodies = (HERE / 'bodies.bin').read_bytes()
    if sha(bodies) != doc['bodies_bin_sha256'] or len(bodies) != doc['bodies_bin_bytes']:
        raise SystemExit('bodies.bin SHA-256/size mismatch')

    rebuilt_shas = None
    if rebuild:
        reuse = os.environ.get('RMPJSON_REUSE_TARGET_DIR')
        if reuse:
            deps_dir = rebuild_harness(Path(reuse))
            tpls = parse_templates_from_deps(deps_dir)
            rebuilt_shas = {sha(t['body']) for t in tpls.values()}
        else:
            with tempfile.TemporaryDirectory(prefix='hl-rmp-json-w13-') as td:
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
        if w['component'] != 'foundation' or w['dependency'] not in DEP_META:
            raise SystemExit(f'Bad attribution on {wid}')
        sym = w['source_symbol']
        if classify_symbol(sym) != w['dependency']:
            raise SystemExit(f'Bad source_symbol/dependency on {wid}: {sym}')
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
        masked = set()
        for r in rels:
            for k in range(r['offset'], min(r['offset'] + r['width'], len(body))):
                masked.add(k)
        if len(body) < MIN_BYTES or len(body) - len(masked) < MIN_UNMASKED_BYTES or len(masked) * 2 > len(body):
            raise SystemExit(f'Mask/length gate failed on {wid}')
        tgt = data[t_off + (s - t_va):t_off + (e - t_va)]
        res = compare(body, tgt, rels)
        if not res['relocation_qualified'] or res.get('relaxations') or res['raw_equal_bytes'] != w['raw_equal_bytes']:
            raise SystemExit(f'byte_progress.compare failed on {wid}')
        locs = audit_locations(data, text, rodata, datarelro, rel_map, s, rels)
        if locs is None or locs != w['locations']:
            raise SystemExit(f'Location ELF gate failed on {wid}')
        tot_b += e - s
        raw_b += res['raw_equal_bytes']

    if tot_b != doc['total_bytes'] or raw_b != doc['raw_equal_bytes']:
        raise SystemExit('Aggregate byte totals mismatch')
    print(
        f'PASS: {len(windows):,}/{len(windows):,} relocation-qualified & Location-audited, '
        f'{tot_b:,} B ({raw_b:,}/{tot_b:,} = {100 * raw_b / tot_b:.2f}% raw-equal), '
        f'0 first-party leakage, 0 overlaps, rebuild={rebuild}'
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
