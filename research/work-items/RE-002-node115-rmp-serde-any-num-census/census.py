#!/usr/bin/env python3
"""Match & verify rustc 1.95.0 workspace ThinLTO dual-authenticated rmp-serde::decode::any_num FDEs against node115.

Matches complete `.text` FDEs of unmodified crates.io `rmp-serde 1.3.0` (`MIT`)
`rmp_serde::decode::any_num<ReadRefReader<[u8]>, V>` (`#[inline(never)]`)
monomorphizations compiled in a workspace `.rlib` + `bin` layout under exact
node #115 settings:
  rustc 1.95.0 (59807616e 2026-04-14), x86_64-unknown-linux-gnu,
  opt-level = 3, overflow-checks = true, lto = "thin",
  tikv-jemallocator = "=0.6.0", serde = "=1.0.229", rmp-serde = "=1.3.0".

Every admitted window is strictly dependency-tagged ONLY (`vendored-crates:rmp-serde`,
`component: "foundation"`, zero first-party credit) and satisfies ALL airtight ELF gates:
  1. Unmodified crates.io `rmp-serde 1.3.0` (`MIT`, `licenses.json`);
     zero harness tokens, zero `drop_in_place` glue, defining symbol strictly
     `_ZN9rmp_serde6decode7any_num*`.
  2. Complete `.eh_frame` `.text` FDE extent in `artifacts/node/115/hl-node`,
     length >= 200 bytes, unmasked bytes >= 150, relocation-masked bytes * 2 <= length,
     and 100% strict relocation-qualified via `tools/byte_progress.compare`
     (zero relaxations).
  3. Dual-relocation ELF authentication:
     (a) `.rodata` PC32 jump-table relocation resolves to a 33-entry (`0xc0..=0xe0`
         MessagePack marker switch) 32-bit relative jump table whose EVERY entry
         lands strictly inside the exact same FDE `[start, end)`.
     (b) PLT32 `call`/`jmp` relocations inside the FDE directly target >= 5
         independently authenticated `serde_core 1.0.229` `Visitor::visit_*`
         FDEs (from committed Wave-10 `RE-002-node115-serde-core-visitor-defaults-census`
         and Wave-11 `RE-002-node115-serde-core-visitor-layouts-census`), and EVERY
         PLT32 callee is strictly either an authenticated `Visitor::visit_*` FDE or
         an authenticated `154 B` `<rmp_serde::decode::Error as serde_core::de::Error>::custom`
         FDE (zero unverified callees).
  4. Zero overlap internally, with live `research/byte-windows.json`, and across
     all committed sibling packets (including Wave-11 `RE-002-node115-serde-core-visitor-layouts-census`
     and `RE-001-node115-first-party-debug-wave1-census`).

Usage (repository root):
  Generate:
    PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-002-node115-rmp-serde-any-num-census/census.py --generate <deps-dir>
  Verify (default):
    PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-002-node115-rmp-serde-any-num-census/census.py --verify
    PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-002-node115-rmp-serde-any-num-census/census.py --verify --rebuild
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


def find_repo_root(start: Path) -> Path:
    for p in (start, *start.parents):
        if (p / 'artifacts/node/115/hl-node').is_file() and (p / 'tools/byte_progress.py').is_file():
            return p
    raise SystemExit('Could not locate hyperliquid-source repository root')


ROOT = find_repo_root(HERE)
TARGET = 'artifacts/node/115/hl-node'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
WINDOW_PREFIX = 'node115-rmp-anynum-'
HARNESS_DIR = 'harness'
BIN_PREFIX = 'hl_node115_rmp_anynum_bin'
MIN_BYTES = 200
MIN_UNMASKED_BYTES = 150
MIN_VISITOR_CALLEES = 5

sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402
from byte_progress import compare, load_registry  # noqa: E402
sys.path.insert(0, str(HERE.parent / 'RE-002-node115-rmp-serde-any-inner-census/reader-overlap'))
from rmp_reader_evidence import ReaderEvidence  # noqa: E402
from census_evidence import is_target_disassembly, own_placements  # noqa: E402


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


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
    _, fdes, _ = fde_extents(data)
    fde_by_start = {f['start']: f['end'] for f in fdes if f['section'] == '.text'}
    return text, rodata, datarelro, fdes, fde_by_start


def load_authenticated_callees():
    """Load independently verified Visitor::visit_* and Error::custom VAs from committed Wave-10/11 censuses."""
    visitor_vas = {}
    err_custom_vas = set()
    sources = [
        ROOT / 'research/work-items/RE-002-node115-serde-core-visitor-defaults-census/census.json',
        ROOT / 'research/work-items/RE-002-node115-serde-core-visitor-layouts-census/census.json',
    ]
    for p in sources:
        d = json.loads(p.read_text())
        for w in d.get('windows') or d.get('entries') or d.get('records') or []:
            va = w['start'] if isinstance(w['start'], int) else int(w['start'], 16)
            visitor_vas[va] = w.get('source_symbol', '')
        for ec in d.get('authenticated_callees', []):
            va = ec['va'] if isinstance(ec['va'], int) else int(ec['va'], 16)
            err_custom_vas.add(va)
    return visitor_vas, err_custom_vas


def verify_jump_table(data: bytes, rodata: dict, jt_va: int, fde_start: int, fde_end: int) -> bool:
    """Verify PC32 target is a valid 33-entry (0xc0..=0xe0) relative jump table landing inside [fde_start, fde_end)."""
    ro_va, ro_off, ro_end = rodata['address'], rodata['offset'], rodata['address'] + rodata['size']
    if not (ro_va <= jt_va and jt_va + 33 * 4 <= ro_end):
        return False
    off = ro_off + (jt_va - ro_va)
    entries = struct.unpack_from('<33i', data, off)
    distinct = set()
    for disp in entries:
        target = jt_va + disp
        if not (fde_start <= target < fde_end):
            return False
        distinct.add(target)
    return len(distinct) >= 10


def authenticate_any_num_window(data: bytes, text: dict, rodata: dict, datarelro: dict,
                                fde_by_start: dict, visitor_vas: dict, err_custom_vas: set,
                                start: int, end: int, relocations: list):
    """Verify PC32 jump-table proof + PLT32 callee proof for an any_num FDE."""
    t_va, t_off = text['address'], text['offset']
    dr_va, dr_end = datarelro['address'], datarelro['address'] + datarelro['size']
    ro_va, ro_end = rodata['address'], rodata['address'] + rodata['size']
    jt_vas = []
    vis_hits = []
    err_hits = []
    unverified_plt = []
    for r in relocations:
        r_off = r['offset']
        r_type = r['type']
        r_add = r['addend']
        disp = struct.unpack_from('<i', data, t_off + (start - t_va) + r_off)[0]
        target = start + r_off + disp - r_add
        if r_type == 4:  # R_X86_64_PLT32
            if target in visitor_vas:
                vis_hits.append(target)
            elif target in err_custom_vas:
                err_hits.append(target)
            else:
                unverified_plt.append(target)
        elif r_type == 2:  # R_X86_64_PC32
            if ro_va <= target < ro_end and verify_jump_table(data, rodata, target, start, end):
                jt_vas.append(target)
            elif not (dr_va <= target < dr_end or ro_va <= target < ro_end):
                return None
    if not jt_vas:
        return None
    if unverified_plt:
        return None
    if len(vis_hits) < MIN_VISITOR_CALLEES:
        return None
    return {
        'jump_table_va': jt_vas[0],
        'visitor_callee_count': len(vis_hits),
        'distinct_visitor_callees': len(set(vis_hits)),
        'error_custom_callee_count': len(err_hits),
        'visitor_callee_vas': sorted(set(vis_hits)),
        'error_custom_callee_vas': sorted(set(err_hits)),
    }


def exact_storage_digest(row):
    """The helpers41 exact placement records both sides instead of sha256."""
    body = row.get('source_body_sha256')
    if body and body == row.get('target_body_sha256') and row.get('relocations') == []:
        return body
    return None


def load_occupied_intervals():
    """Load all occupied intervals from live byte-windows.json and all committed sibling work-item packets."""
    intervals = []
    bw = load_registry(ROOT)
    readers = ReaderEvidence(ROOT, HERE, bw, WINDOW_PREFIX)
    placements = own_placements(ROOT, bw, WINDOW_PREFIX)
    for w in bw['windows']:
        if w.get('id', '').startswith(WINDOW_PREFIX):
            continue
        intervals.append((w['start'], w['end'], 'byte-windows.json'))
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
                # A later packet can re-link one of these registered FDEs.
                # Skip only its digest-pinned record for that same body.
                body = w.get('sha256')
                if p == wi_root / 'RE-009-i3910-helpers41/comparison.json':
                    body = exact_storage_digest(w)
                if (body and isinstance(d, dict) and d.get('target_sha256') == TARGET_SHA256
                        and (p, w.get('id'), s, e, body) in placements):
                    continue
                intervals.append((s, e, p.parent.name))
    intervals.sort()
    merged = []
    for s, e, src in intervals:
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
        *deps_dir.glob('*rmp_anynum_lib*.rcgu.o'),
    })
    if not objs:
        raise SystemExit(f'No {BIN_PREFIX} / rmp_anynum_lib .rcgu.o files found in {deps_dir}')
    templates = {}
    for obj_p in objs:
        obj = obj_p.read_bytes()
        for names, body, rels in object_functions_xindex(obj):
            sym = next(
                (n for n in names
                 if n.startswith('_ZN9rmp_serde6decode7any_num')
                 and 'drop_in_place' not in n
                 and 'hl_node115' not in n),
                None,
            )
            if not sym or len(body) < MIN_BYTES:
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
            unmasked_len = len(body) - len(masked)
            if unmasked_len < MIN_UNMASKED_BYTES or len(masked) * 2 > len(body):
                continue
            rel_dicts.sort(key=lambda r: (r['offset'], r['type'], r['addend']))
            mb = bytearray(body)
            for k in masked:
                mb[k] = 0
            rel_key = tuple((r['offset'], r['width'], r['type'], r['addend']) for r in rel_dicts)
            key = (len(body), bytes(mb), rel_key)
            if key not in templates:
                templates[key] = {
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
    text, rodata, datarelro, fdes, fde_by_start = load_node115_elf(data)
    t_va, t_off = text['address'], text['offset']
    visitor_vas, err_custom_vas = load_authenticated_callees()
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
    rejected_auth = 0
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
            auth = authenticate_any_num_window(
                data, text, rodata, datarelro, fde_by_start,
                visitor_vas, err_custom_vas, s, e, rel_dicts,
            )
            if auth is None:
                rejected_auth += 1
                continue
            matched[s] = (s, e, tpl, res, auth)

    # Build deduplicated bodies.bin & compact census.json
    rows = sorted(matched.values(), key=lambda x: x[0])
    # Verify internal disjointness
    for i in range(1, len(rows)):
        if rows[i][0] < rows[i - 1][1]:
            raise SystemExit(f'Internal overlap at {rows[i][0]:#x}')

    bodies_buf = bytearray()
    body_index = {}
    windows = []
    for s, e, tpl, res, auth in rows:
        body = tpl['body']
        bsha = sha(body)
        if bsha not in body_index:
            boff = len(bodies_buf)
            bodies_buf.extend(body)
            body_index[bsha] = (boff, len(body))
        boff, blen = body_index[bsha]
        windows.append({
            'id': f'{WINDOW_PREFIX}{s:x}',
            'target': 'node115',
            'component': 'foundation',
            'dependency': 'vendored-crates:rmp-serde',
            'crate': 'rmp-serde',
            'crate_version': '1.3.0',
            'license': 'MIT',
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
            'elf_proof': auth,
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
        'crate': 'rmp-serde',
        'crate_version': '1.3.0',
        'dependency': 'vendored-crates:rmp-serde',
        'component': 'foundation',
        'window_prefix': WINDOW_PREFIX,
        'window_count': len(windows),
        'total_bytes': total_bytes,
        'raw_equal_bytes': raw_bytes,
        'unique_templates': len(body_index),
        'bodies_bin_bytes': len(bodies_buf),
        'bodies_bin_sha256': sha(bytes(bodies_buf)),
        'rejected_unauthenticated_callees': rejected_auth,
        'authenticated_visitor_pool_size': len(visitor_vas),
        'authenticated_error_custom_pool_size': len(err_custom_vas),
        'windows': windows,
    }
    (HERE / 'census.json').write_text(json.dumps(summary, separators=(',', ':')) + '\n')
    print(
        f'GENERATED: {len(windows):,} windows / {total_bytes:,} B '
        f'({raw_bytes:,}/{total_bytes:,} = {100 * raw_bytes / max(total_bytes, 1):.2f}% raw-equal), '
        f'{len(body_index)} unique templates, bodies.bin={len(bodies_buf):,} B, '
        f'rejected_auth={rejected_auth}'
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
    text, rodata, datarelro, _, fde_by_start = load_node115_elf(data)
    t_va, t_off = text['address'], text['offset']
    visitor_vas, err_custom_vas = load_authenticated_callees()
    occupied = load_occupied_intervals()

    doc = json.loads((HERE / 'census.json').read_text())
    bodies = (HERE / 'bodies.bin').read_bytes()
    if sha(bodies) != doc['bodies_bin_sha256'] or len(bodies) != doc['bodies_bin_bytes']:
        raise SystemExit('bodies.bin SHA-256/size mismatch')

    rebuilt_shas = None
    if rebuild:
        with tempfile.TemporaryDirectory(prefix='hl-rmp-anynum-') as td:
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
        if w['dependency'] != 'vendored-crates:rmp-serde' or w['component'] != 'foundation':
            raise SystemExit(f'Bad attribution on {wid}')
        sym = w['source_symbol']
        if not sym.startswith('_ZN9rmp_serde6decode7any_num') or 'drop_in_place' in sym or 'hl_node115' in sym:
            raise SystemExit(f'Bad source_symbol on {wid}: {sym}')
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
        if not res['relocation_qualified'] or res['raw_equal_bytes'] != w['raw_equal_bytes']:
            raise SystemExit(f'byte_progress.compare failed on {wid}')
        auth = authenticate_any_num_window(
            data, text, rodata, datarelro, fde_by_start,
            visitor_vas, err_custom_vas, s, e, rels,
        )
        if auth is None or auth != w['elf_proof']:
            raise SystemExit(f'Dual ELF authentication failed on {wid}')
        tot_b += e - s
        raw_b += res['raw_equal_bytes']

    if tot_b != doc['total_bytes'] or raw_b != doc['raw_equal_bytes']:
        raise SystemExit('Aggregate byte totals mismatch')
    print(
        f'PASS: {len(windows):,}/{len(windows):,} relocation-qualified & dual-ELF-authenticated, '
        f'{tot_b:,} B ({raw_b:,}/{tot_b:,} = {100 * raw_b / tot_b:.2f}% raw-equal), '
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
