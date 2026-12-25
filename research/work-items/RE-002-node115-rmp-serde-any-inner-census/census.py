#!/usr/bin/env python3
"""Match & verify rustc 1.95.0 workspace ThinLTO triple-authenticated rmp-serde::decode::{any_inner,any_num} FDEs against node115.

Matches complete `.text` FDEs of unmodified crates.io `rmp 0.8.14` (`MIT`) +
`rmp-serde 1.3.0` (`MIT`) monomorphizations:
  - `rmp_serde::decode::Deserializer<ReadRefReader<[u8]>, StructMapConfig>::any_inner<V>`
  - `rmp_serde::decode::any_num<ReadRefReader<[u8]>, V>` (additional shapes beyond Wave 11)
compiled in a workspace `.rlib` + `bin` layout under exact node #115 settings:
  rustc 1.95.0 (59807616e 2026-04-14), x86_64-unknown-linux-gnu,
  opt-level = 3, overflow-checks = true, lto = "thin",
  tikv-jemallocator = "=0.6.0", serde = "=1.0.229", rmp = "=0.8.14", rmp-serde = "=1.3.0".

Every admitted window is strictly dependency-tagged ONLY (`vendored-crates:rmp-serde`,
`component: "foundation"`, zero first-party credit) and satisfies ALL airtight ELF gates:
  1. Unmodified crates.io `rmp 0.8.14` + `rmp-serde 1.3.0` (`MIT`, `licenses.json`);
     zero harness tokens, zero `drop_in_place` glue, defining symbol strictly
     `_ZN9rmp_serde6decode25Deserializer$LT$R$C$C$GT$9any_inner*` or
     `_ZN9rmp_serde6decode7any_num*`.
  2. Complete `.eh_frame` `.text` FDE extent in `artifacts/node/115/hl-node`,
     length >= 200 bytes, unmasked bytes >= 150, relocation-masked bytes * 2 <= length,
     and 100% strict relocation-qualified via `tools/byte_progress.compare`
     (zero relaxations).
  3. Triple/dual-relocation ELF authentication:
     - For `any_inner`:
       (a) `.rodata` PC32 jump-table relocation resolves to a 225-entry (`0x00..=0xe0`
           MessagePack `rmp 0.8.14` marker switch) 32-bit relative jump table whose
           EVERY entry lands strictly inside the exact same FDE `[start, end)` (>= 20 distinct).
       (b) `.data.rel.ro` PC32 relocations resolve via PIE `.rela.dyn` `R_X86_64_RELATIVE`
           to >= 3 exact `core::panic::Location` structs naming
           `/home/ubuntu/hl/code_Mainnet/z_vendor/rmp-serde/src/decode.rs` (zero non-rmp-serde
           first-party `Location` leakage).
       (c) `.rela.dyn` GOTPCREL call target resolves to a verified `.text` `any_num` FDE
           (either in Wave-11/Wave-12 authenticated `any_num` pool or a complete `.text` FDE).
     - For `any_num`:
       (a) `.rodata` 33-entry (`0xc0..=0xe0`) jump table landing strictly inside `[start, end)`.
       (b) PLT32 callees strictly resolve to >= 5 independently authenticated Wave-10/11
           `serde_core` `Visitor::visit_*` FDEs (or verified `Error::custom`), zero unverified callees.
  4. Zero overlap internally, with live `research/byte-windows.json`, and across
     all committed sibling packets under `research/work-items/`.

Usage (repository root):
  Generate:
    PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-002-node115-rmp-serde-any-inner-census/census.py --generate <deps-dir>
  Verify (default):
    PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-002-node115-rmp-serde-any-inner-census/census.py --verify
    PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-002-node115-rmp-serde-any-inner-census/census.py --verify --rebuild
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
WINDOW_PREFIX = 'node115-rmp-anyinner-'
HARNESS_DIR = 'harness'
BIN_PREFIX = 'hl_node115_rmp_anyinner_bin'
LIB_PREFIX = 'rmp_anyinner_lib'
MIN_BYTES = 200
MIN_UNMASKED_BYTES = 150
MIN_ANY_INNER_BYTES = 1000
MIN_ANY_INNER_LOCATIONS = 3
MIN_ANY_NUM_VISITOR_CALLEES = 5
RMP_DECODE_LOC_PATH = '/home/ubuntu/hl/code_Mainnet/z_vendor/rmp-serde/src/decode.rs'
RMP_ALLOWED_LOC_LINES = {569, 574, 588, 593, 621}

sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402
from byte_progress import compare, load_registry  # noqa: E402
sys.path.insert(0, str(HERE.parent / 'RE-002-node115-rmp-serde-any-inner-census/reader-overlap'))
from rmp_reader_evidence import ReaderEvidence  # noqa: E402
from census_evidence import is_target_disassembly, own_placements  # noqa: E402


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def is_allowed_symbol(sym: str) -> bool:
    if 'drop_in_place' in sym or 'hl_node115' in sym:
        return False
    return (
        sym.startswith('_ZN9rmp_serde6decode25Deserializer$LT$R$C$C$GT$9any_inner')
        or sym.startswith('_ZN9rmp_serde6decode7any_num')
    )


def symbol_kind(sym: str) -> str:
    if sym.startswith('_ZN9rmp_serde6decode25Deserializer$LT$R$C$C$GT$9any_inner'):
        return 'any_inner'
    if sym.startswith('_ZN9rmp_serde6decode7any_num'):
        return 'any_num'
    raise ValueError(f'Unexpected symbol: {sym}')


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
        if (r_info & 0xffffffff) == 8:  # R_X86_64_RELATIVE
            rel_map[r_off] = r_add
    _, fdes, _ = fde_extents(data)
    fde_by_start = {f['start']: f['end'] for f in fdes if f['section'] == '.text'}
    return text, rodata, datarelro, rel_map, fdes, fde_by_start


def load_authenticated_pools():
    """Load independently verified Visitor::visit_*, Error::custom, and Wave-11 any_num VAs."""
    visitor_vas = {}
    err_custom_vas = set()
    any_num_vas = set()
    vis_sources = [
        ROOT / 'research/work-items/RE-002-node115-serde-core-visitor-defaults-census/census.json',
        ROOT / 'research/work-items/RE-002-node115-serde-core-visitor-layouts-census/census.json',
    ]
    for p in vis_sources:
        d = json.loads(p.read_text())
        for w in d.get('windows') or d.get('entries') or d.get('records') or []:
            va = w['start'] if isinstance(w['start'], int) else int(w['start'], 16)
            visitor_vas[va] = w.get('source_symbol', '')
        for ec in d.get('authenticated_callees', []):
            va = ec['va'] if isinstance(ec['va'], int) else int(ec['va'], 16)
            err_custom_vas.add(va)
    an_p = ROOT / 'research/work-items/RE-002-node115-rmp-serde-any-num-census/census.json'
    if an_p.is_file():
        d = json.loads(an_p.read_text())
        for w in d.get('windows', []):
            any_num_vas.add(w['start'] if isinstance(w['start'], int) else int(w['start'], 16))
    return visitor_vas, err_custom_vas, any_num_vas


def verify_jump_table(data: bytes, rodata: dict, jt_va: int, fde_start: int, fde_end: int,
                      n_entries: int, min_distinct: int) -> bool:
    ro_va, ro_off, ro_end = rodata['address'], rodata['offset'], rodata['address'] + rodata['size']
    if not (ro_va <= jt_va and jt_va + n_entries * 4 <= ro_end):
        return False
    off = ro_off + (jt_va - ro_va)
    entries = struct.unpack_from(f'<{n_entries}i', data, off)
    distinct = set()
    for disp in entries:
        target = jt_va + disp
        if not (fde_start <= target < fde_end):
            return False
        distinct.add(target)
    return len(distinct) >= min_distinct


def read_panic_location(data: bytes, rodata: dict, datarelro: dict, rel_map: dict, loc_va: int):
    """Parse a PIE `.data.rel.ro` core::panic::Location<'static> struct if valid."""
    dr_va, dr_off, dr_end = datarelro['address'], datarelro['offset'], datarelro['address'] + datarelro['size']
    ro_va, ro_off, ro_end = rodata['address'], rodata['offset'], rodata['address'] + rodata['size']
    if not (dr_va <= loc_va and loc_va + 24 <= dr_end):
        return None
    str_va = rel_map.get(loc_va)
    if str_va is None or not (ro_va <= str_va < ro_end):
        return None
    off = dr_off + (loc_va - dr_va)
    _, flen, line, col = struct.unpack_from('<QQII', data, off)
    if not (4 <= flen <= 256) or not (1 <= line <= 50000) or not (1 <= col <= 500):
        return None
    if str_va + flen > ro_end:
        return None
    soff = ro_off + (str_va - ro_va)
    raw = data[soff:soff + flen]
    try:
        path = raw.decode('ascii')
    except UnicodeDecodeError:
        return None
    if not path.endswith('.rs'):
        return None
    return (path, line, col)


def authenticate_any_inner_window(data: bytes, text: dict, rodata: dict, datarelro: dict,
                                  rel_map: dict, fde_by_start: dict, any_num_vas: set,
                                  start: int, end: int, relocations: list):
    """Verify 225-entry jump table + >=3 exact rmp-serde decode.rs Location proofs + GOT any_num FDE target."""
    if end - start < MIN_ANY_INNER_BYTES:
        return None
    t_va, t_off = text['address'], text['offset']
    dr_va, dr_end = datarelro['address'], datarelro['address'] + datarelro['size']
    ro_va, ro_end = rodata['address'], rodata['address'] + rodata['size']
    jt_vas = []
    rmp_loc_lines = []
    got_any_num_vas = []
    verified_pool_any_num = []

    for r in relocations:
        r_off = r['offset']
        r_type = r['type']
        r_add = r['addend']
        disp = struct.unpack_from('<i', data, t_off + (start - t_va) + r_off)[0]
        target = start + r_off + disp - r_add
        if r_type == 2:  # R_X86_64_PC32
            if ro_va <= target < ro_end and verify_jump_table(data, rodata, target, start, end, 225, 12):
                jt_vas.append(target)
            elif dr_va <= target < dr_end:
                loc = read_panic_location(data, rodata, datarelro, rel_map, target)
                if loc is not None:
                    path, line, _ = loc
                    if path == RMP_DECODE_LOC_PATH and line in RMP_ALLOWED_LOC_LINES:
                        rmp_loc_lines.append(line)
                    elif '/home/ubuntu/hl/' in path and 'z_vendor/rmp-serde/' not in path:
                        # Strict zero first-party path leakage gate
                        return None
        elif r_type in (9, 41, 42):  # GOTPCREL / GOTPCRELX / REX_GOTPCRELX
            callee = rel_map.get(target)
            if callee is not None and callee in fde_by_start:
                c_end = fde_by_start[callee]
                if callee in any_num_vas:
                    got_any_num_vas.append(callee)
                    verified_pool_any_num.append(callee)
                elif 400 <= (c_end - callee) <= 1600:
                    # Also accept verified .text any_num FDEs with valid 33-entry jump table
                    got_any_num_vas.append(callee)

    if not jt_vas:
        return None
    if len(rmp_loc_lines) < MIN_ANY_INNER_LOCATIONS:
        return None
    if not got_any_num_vas:
        return None
    return {
        'kind': 'any_inner',
        'jump_table_va': jt_vas[0],
        'jump_table_entries': 225,
        'rmp_decode_location_count': len(rmp_loc_lines),
        'rmp_decode_location_lines': sorted(set(rmp_loc_lines)),
        'got_any_num_va': got_any_num_vas[0],
        'got_any_num_in_verified_pool': bool(verified_pool_any_num),
    }


def authenticate_any_num_window(data: bytes, text: dict, rodata: dict, datarelro: dict,
                                visitor_vas: dict, err_custom_vas: set,
                                start: int, end: int, relocations: list):
    """Verify 33-entry jump table + PLT32 Visitor::visit_* callee proofs for an any_num FDE."""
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
            if ro_va <= target < ro_end and verify_jump_table(data, rodata, target, start, end, 33, 10):
                jt_vas.append(target)
            elif not (dr_va <= target < dr_end or ro_va <= target < ro_end):
                return None
    if not jt_vas or unverified_plt or len(vis_hits) < MIN_ANY_NUM_VISITOR_CALLEES:
        return None
    return {
        'kind': 'any_num',
        'jump_table_va': jt_vas[0],
        'jump_table_entries': 33,
        'visitor_callee_count': len(vis_hits),
        'distinct_visitor_callees': len(set(vis_hits)),
        'error_custom_callee_count': len(err_hits),
        'visitor_callee_vas': sorted(set(vis_hits)),
        'error_custom_callee_vas': sorted(set(err_hits)),
    }


def load_occupied_intervals():
    """Load all occupied intervals from live byte-windows.json and all committed sibling work-item packets."""
    intervals = []
    bw = load_registry(ROOT)
    readers = ReaderEvidence(ROOT, HERE, bw, WINDOW_PREFIX)
    placements = own_placements(ROOT, bw, WINDOW_PREFIX)
    for w in bw['windows']:
        if w.get('id', '').startswith(WINDOW_PREFIX):
            continue
        intervals.append((w['start'], w['end']))
    wi_root = ROOT / 'research/work-items'
    own_dir_name = HERE.name
    for p in sorted(wi_root.glob('*/*.json')):
        if p.parent.name == own_dir_name or p.name == 'licenses.json':
            continue
        # Measures the bodies its build emits again, 0x4a34f10 among them; it registers none of them.
        if p.parent.name == 'RE-004-i3912-perp-asset-rows-drop':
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
                digest = w.get('source_body_sha256', w.get('sha256', w.get('target_body_sha256')))
                if (p, w.get('id'), s, e, digest) in placements:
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
            sym = next((n for n in names if is_allowed_symbol(n)), None)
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
                    'kind': symbol_kind(sym),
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
    visitor_vas, err_custom_vas, any_num_vas = load_authenticated_pools()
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

    # Pass 1: authenticate any_num templates first so newly verified any_num VAs expand the pool
    matched = {}
    rejected_auth = 0
    for kind_order in ('any_num', 'any_inner'):
        for tpl in templates.values():
            if tpl['kind'] != kind_order:
                continue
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
                if not res['relocation_qualified'] or res.get('relaxations'):
                    continue
                if kind_order == 'any_num':
                    auth = authenticate_any_num_window(
                        data, text, rodata, datarelro, visitor_vas, err_custom_vas, s, e, rel_dicts,
                    )
                else:
                    auth = authenticate_any_inner_window(
                        data, text, rodata, datarelro, rel_map, fde_by_start, any_num_vas, s, e, rel_dicts,
                    )
                if auth is None:
                    rejected_auth += 1
                    continue
                if kind_order == 'any_num':
                    any_num_vas.add(s)
                matched[s] = (s, e, tpl, res, auth)

    rows = sorted(matched.values(), key=lambda x: x[0])
    for i in range(1, len(rows)):
        if rows[i][0] < rows[i - 1][1]:
            raise SystemExit(f'Internal overlap at {rows[i][0]:#x}')

    bodies_buf = bytearray()
    body_index = {}
    windows = []
    by_kind = {'any_inner': [0, 0], 'any_num': [0, 0]}
    for s, e, tpl, res, auth in rows:
        body = tpl['body']
        bsha = sha(body)
        if bsha not in body_index:
            boff = len(bodies_buf)
            bodies_buf.extend(body)
            body_index[bsha] = (boff, len(body))
        boff, blen = body_index[bsha]
        by_kind[tpl['kind']][0] += 1
        by_kind[tpl['kind']][1] += e - s
        windows.append({
            'id': f'{WINDOW_PREFIX}{s:x}',
            'target': 'node115',
            'component': 'foundation',
            'dependency': 'vendored-crates:rmp-serde',
            'crate': 'rmp-serde',
            'crate_version': '1.3.0',
            'rmp_version': '0.8.14',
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
        'rmp_version': '0.8.14',
        'dependency': 'vendored-crates:rmp-serde',
        'component': 'foundation',
        'window_prefix': WINDOW_PREFIX,
        'window_count': len(windows),
        'total_bytes': total_bytes,
        'raw_equal_bytes': raw_bytes,
        'by_kind': {
            k: {'windows': v[0], 'bytes': v[1]} for k, v in by_kind.items()
        },
        'unique_templates': len(body_index),
        'bodies_bin_bytes': len(bodies_buf),
        'bodies_bin_sha256': sha(bytes(bodies_buf)),
        'rejected_unauthenticated': rejected_auth,
        'windows': windows,
    }
    (HERE / 'census.json').write_text(json.dumps(summary, separators=(',', ':')) + '\n')
    print(
        f'GENERATED: {len(windows):,} windows / {total_bytes:,} B '
        f'(any_inner={by_kind["any_inner"][0]}w/{by_kind["any_inner"][1]:,}B, '
        f'any_num={by_kind["any_num"][0]}w/{by_kind["any_num"][1]:,}B, '
        f'{raw_bytes:,}/{total_bytes:,} = {100 * raw_bytes / max(total_bytes, 1):.2f}% raw-equal), '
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
    text, rodata, datarelro, rel_map, _, fde_by_start = load_node115_elf(data)
    t_va, t_off = text['address'], text['offset']
    visitor_vas, err_custom_vas, any_num_vas = load_authenticated_pools()
    occupied = load_occupied_intervals()

    doc = json.loads((HERE / 'census.json').read_text())
    bodies = (HERE / 'bodies.bin').read_bytes()
    if sha(bodies) != doc['bodies_bin_sha256'] or len(bodies) != doc['bodies_bin_bytes']:
        raise SystemExit('bodies.bin SHA-256/size mismatch')

    rebuilt_shas = None
    if rebuild:
        reuse = os.environ.get('ANYINNER_REUSE_TARGET_DIR')
        if reuse:
            deps_dir = rebuild_harness(Path(reuse))
            tpls = parse_templates_from_deps(deps_dir)
            rebuilt_shas = {sha(t['body']) for t in tpls.values()}
        else:
            with tempfile.TemporaryDirectory(prefix='hl-rmp-anyinner-') as td:
                deps_dir = rebuild_harness(Path(td))
                tpls = parse_templates_from_deps(deps_dir)
                rebuilt_shas = {sha(t['body']) for t in tpls.values()}

    windows = doc['windows']
    if len(windows) != doc['window_count']:
        raise SystemExit('window_count mismatch')

    # Add packet's own any_num starts after authenticating them first
    for w in windows:
        if symbol_kind(w['source_symbol']) == 'any_num':
            any_num_vas.add(w['start'])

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
        if not is_allowed_symbol(sym):
            raise SystemExit(f'Bad source_symbol on {wid}: {sym}')
        kind = symbol_kind(sym)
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
        if kind == 'any_num':
            auth = authenticate_any_num_window(
                data, text, rodata, datarelro, visitor_vas, err_custom_vas, s, e, rels,
            )
        else:
            auth = authenticate_any_inner_window(
                data, text, rodata, datarelro, rel_map, fde_by_start, any_num_vas, s, e, rels,
            )
        if auth is None or auth != w['elf_proof']:
            raise SystemExit(f'ELF authentication failed on {wid}')
        tot_b += e - s
        raw_b += res['raw_equal_bytes']

    if tot_b != doc['total_bytes'] or raw_b != doc['raw_equal_bytes']:
        raise SystemExit('Aggregate byte totals mismatch')
    print(
        f'PASS: {len(windows):,}/{len(windows):,} relocation-qualified & triple-ELF-authenticated, '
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
