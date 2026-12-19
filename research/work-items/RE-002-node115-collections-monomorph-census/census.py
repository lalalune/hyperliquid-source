#!/usr/bin/env python3
"""Match & verify rustc 1.95.0 workspace ThinLTO stdlib collections/sort monomorphizations against node115.

Matches complete `.text` FDEs of unmodified `rustc 1.95.0` sysroot (`MIT OR Apache-2.0`)
collection and sorting monomorphizations:
  - `rust-core`:  `core::slice::sort::*` (`driftsort_main`, `drift::sort`, `quicksort::quicksort`,
                  `smallsort::{small_sort_general_with_scratch, insertion_sort_shift_left, ...}`)
  - `rust-alloc`: `alloc::collections::btree::*`, `alloc::collections::vec_deque::*`,
                  `alloc::raw_vec::*`, `alloc::vec::*`

Compiled in a workspace `.rlib` + `bin` layout (`harness/`) under exact node #115 settings:
  rustc 1.95.0 (59807616e 2026-04-14), x86_64-unknown-linux-gnu,
  opt-level = 3, overflow-checks = true, lto = "thin",
  tikv-jemallocator = "=0.6.0", #![forbid(unsafe_code)], --offline --locked.

Every admitted window is strictly dependency-tagged ONLY (`rust-core` or `rust-alloc`,
`component: "foundation"`, zero first-party credit) and satisfies ALL airtight ELF gates:
  1. Unmodified `rustc 1.95.0` sysroot symbol strictly under `core::slice::sort`,
     `alloc::collections::btree`, `alloc::collections::vec_deque`, `alloc::raw_vec`,
     or `alloc::vec`; zero harness tokens (`hl_w12_coll`), zero `drop_in_place` glue.
  2. Complete `.eh_frame` `.text` FDE extent in `artifacts/node/115/hl-node`,
     length >= 64 bytes, unmasked bytes >= 48, relocation-masked bytes * 2 <= length,
     and 100% strict relocation-qualified via `tools/byte_progress.compare`
     (zero relaxations).
  3. `.data.rel.ro` `core::panic::Location` ELF gate: EVERY PC32 relocation resolving
     to a `.data.rel.ro` `Location` struct MUST point strictly to an unmodified sysroot
     `alloc/src/*` or `core/src/*` file (zero first-party paths ever permitted), and all
     Location-carrying FDEs record their exact authenticated `Location` paths in `elf_proof`.
  4. Zero overlap internally, with live Wave-11 `research/byte-windows.json` (excluding
     self-prefix `node115-coll-w12-*` post-consolidation), and across all committed sibling
     work-item claims. An uncredited comparison against the same registered
     body or a recorded extent failure is not a second window.

Usage (repository root):
  Generate:
    PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-002-node115-collections-monomorph-census/census.py --generate <deps-dir>
  Verify (default):
    PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-002-node115-collections-monomorph-census/census.py --verify
    PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-002-node115-collections-monomorph-census/census.py --verify --rebuild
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
WINDOW_PREFIX = 'node115-coll-w12-'
HARNESS_DIR = 'harness'
MIN_BYTES = 64
MIN_UNMASKED_BYTES = 48
ALLOWED_LOC_SUBSTRINGS = (
    'library/alloc/src/',
    'library/core/src/',
)

sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402
from byte_progress import compare, load_registry  # noqa: E402
from peer_comparisons import same_source  # noqa: E402
from census_evidence import own_placements, owned_repeat_extents, repeats_owned_window  # noqa: E402
from census_evidence import is_target_disassembly  # noqa: E402


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def classify_symbol(sym: str):
    if 'drop_in_place' in sym or 'hl_w12_coll' in sym:
        return None
    if '5btree' in sym or 'alloc..collections..btree' in sym:
        return ('rust-alloc', 'alloc', 'btree')
    if '9vec_deque' in sym or 'alloc..collections..vec_deque' in sym:
        return ('rust-alloc', 'alloc', 'vec_deque')
    if '7raw_vec' in sym or 'alloc..raw_vec' in sym:
        return ('rust-alloc', 'alloc', 'raw_vec')
    if 'alloc3vec' in sym or 'alloc..vec' in sym:
        return ('rust-alloc', 'alloc', 'vec')
    if '5slice4sort' in sym or 'core..slice..sort' in sym:
        return ('rust-core', 'core', 'sort')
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
    ro_va, ro_off, ro_end = rodata['address'], rodata['offset'], rodata['address'] + rodata['size']
    dr_va, dr_off, dr_end = datarelro['address'], datarelro['offset'], datarelro['address'] + datarelro['size']
    rel_map = {}
    for pos in range(reladyn['offset'], reladyn['offset'] + reladyn['size'], 24):
        r_off, r_info, r_add = struct.unpack_from('<QQq', data, pos)
        if (r_info & 0xffffffff) == 8:
            rel_map[r_off] = r_add
    loc_by_va = {}
    for off_va, ptr in rel_map.items():
        if dr_va <= off_va <= dr_end - 24 and ro_va <= ptr < ro_end:
            f_off = dr_off + (off_va - dr_va)
            flen, line, col = struct.unpack_from('<QII', data, f_off + 8)
            if 6 <= flen <= 220 and 1 <= line <= 50000 and 1 <= col <= 500 and ptr + flen <= ro_end:
                raw = data[ro_off + (ptr - ro_va):ro_off + (ptr - ro_va) + flen]
                if raw.endswith(b'.rs') and all(32 <= b < 127 for b in raw):
                    loc_by_va[off_va] = f"{raw.decode('ascii')}:{line}"
    _, fdes, _ = fde_extents(data)
    fde_by_start = {f['start']: f['end'] for f in fdes if f['section'] == '.text'}
    return text, rodata, datarelro, loc_by_va, fdes, fde_by_start


def check_location_proof(data: bytes, text: dict, loc_by_va: dict, start: int, relocations: list):
    """Inspect all PC32 relocations resolving to .data.rel.ro panic::Location structs; reject any non-sysroot path."""
    t_va, t_off = text['address'], text['offset']
    locs = []
    for r in relocations:
        if r['type'] == 2:
            disp = struct.unpack_from('<i', data, t_off + (start - t_va) + r['offset'])[0]
            target_va = start + r['offset'] + disp - r['addend']
            loc = loc_by_va.get(target_va)
            if loc is not None:
                if not any(sub in loc for sub in ALLOWED_LOC_SUBSTRINGS):
                    return None
                locs.append(loc.split('library/', 1)[-1])
    return sorted(set(locs))


def repeats_owned_comparison(row, owner):
    """RE-008: distinguish an unregistered comparison from a new claim."""
    if (not owner or 'id' in row or 'comparison' not in row
            or row.get('target_body_sha256') != owner['target_body_sha256']):
        return False
    # Some comparison packets call this field source_length. Never
    # resolve an ambiguous size by choosing one spelling over the other.
    if 'source_length' in row and 'source_size' in row:
        return False
    size = row.get('source_size', row.get('source_length'))
    if type(size) is not int or size <= 0:
        return False
    if size != owner['end'] - owner['start']:
        return row['comparison'] is None
    return same_source(owner, row.get('source_body_sha256'))


def repeats_census_comparison(row, original):
    """A later packet's unregistered record of this census's own comparison.

    It names no window id and pairs exactly this census's compiled body
    with exactly the same #115 bytes, so it repeats this evidence and is
    no competing claim. Any other body or target digest stays occupied.
    """
    return (original is not None and 'id' not in row
            and row.get('source_body_sha256') == original['source_body_sha256']
            and row.get('target_body_sha256') == original['target_body_sha256'])



def repeats_registered_owner(row, owner, original):
    """A verbatim copy of the live registry row that holds this census's window.

    The registry is the claim; a packet that lists the same row (for
    instance to cite a helper) repeats it. The copy must carry this
    census's id and extent and equal the registered row field for field.
    """
    return (original is not None and owner is not None
            and row.get('id') == owner['id'] == original['id']
            and (row.get('start'), row.get('end')) == (original['start'], original['end'])
            and row == {k: v for k, v in owner.items() if k != 'prior_candidate'})

def raw_length_mismatch(packet, row, owner):
    """Verify both raw bodies in a negative comparison with hex addresses."""
    if (not owner or not isinstance(packet, dict) or packet.get('target') != TARGET_SHA256
            or 'target_sha256' in packet or packet.get('masks') != []
            or any(k in row for k in ('id', 'comparison', 'source_size'))):
        return False
    try:
        target = bytes.fromhex(row['raw'])
        source = bytes.fromhex(row['source'])
    except (KeyError, TypeError, ValueError):
        return False
    return (0 < len(source) == row.get('source_length') and len(source) != len(target)
            and len(target) == row.get('target_length') == owner['end'] - owner['start']
            and hashlib.sha256(target).hexdigest() == owner['target_body_sha256']
            and hashlib.sha256(source).hexdigest() == row.get('source_sha256'))


def repeats_btree_drop(owner, row):
    # RE-006 records the ELF digest, not the digest of its unlinked compiler section.
    return (owner is not None and row.get('size') == owner['end'] - owner['start'] == 139
            and row.get('sha256') == owner['target_body_sha256'] == owner['source']['body_sha256'])


# These reader replays index compiler bodies separately from ELF hashes.
READER_RECORDS = {
    'RE-001-node115-foundation-small-map-json-wave2': 'd6d8d1d67778a41b9678f25611e3fdce26c4cd7ccede3026797b87b5b6b735ba',
    'RE-001-node115-foundation-small-map-json-wave3': '2056a57faf8b6e7ee9297d4c4d3f3960e7d4438e82cb56b677b1d3434bdcf452',
    'RE-002-node115-elf-rmp-action-readers': '8b18e42739fe05c54dfa9e4dffaea4fd036d1c5236f135d529a690c0db7e8e80',
    'RE-002-node115-elf-rmp-message-readers': 'a963043e700098ce2042279d9c52c35f85b72e8bac4a0fa9cea00a6baa5a0e4a',
    'RE-002-node115-elf-json-small-map': '66b7b7b8b1888bd208299ca856ab3a634d3a976829cb720785a9b6812d9d997b',
    'RE-002-node115-elf-rmp-struct-readers': 'aef5a51ead7ececa8f5714095dba0f250adc763e29a3582fd79e30cf691fb807',
}


def repeats_reader_model(row, model, owner, original):
    """Require both the exact linked owner and its original compiler section."""
    if (not owner or not original or 'id' in row or owner.get('comparison_mode') == 'extent-mismatch'
            or owner['target'] != 'node115' or owner['id'] != original['id']
            or (row['start'], row['end']) != (original['start'], original['end'])
            or (row['start'], row['end']) != (owner['start'], owner['end'])):
        return False
    fields = [dict(offset=f['offset'], type=f['kind'], addend=f['addend'], width=4)
              for f in model['fields']]
    return (row['sha256'] == owner['target_body_sha256'] == owner['source']['body_sha256']
            == original['target_body_sha256']
            and sha(bytes.fromhex(model['body'])) == original['source_body_sha256']
            and fields == original['relocations'] and row['raw_equal'] == original['raw_equal_bytes'])


# This packet freezes existing helper owners; it claims no new helper windows.
HELPER_SNAPSHOT = 'RE-012-i3921-info-api-rebuild-time-helper/helpers.json'
HELPER_SNAPSHOT_SHA256 = 'e11397c0e0b29c2e06d289187c414507676fe1e6dd23d905892a474da96b2030'


def repeats_helper_snapshot(path, row, owner, original):
    """Accept only the pinned snapshot of this census's exact linked owner."""
    if (path != HERE.parent / HELPER_SNAPSHOT or not owner or not original
            or row != {k: v for k, v in owner.items() if k != 'prior_candidate'}):
        return False
    payload = path.read_bytes()
    if sha(payload) != HELPER_SNAPSHOT_SHA256 or row not in json.loads(payload):
        return False
    prior = owner.get('prior_candidate', {})
    if (any(row.get(k) != original[k] or prior.get(k) != original[k]
            for k in ('id', 'target', 'start', 'end', 'target_body_sha256'))
            or prior.get('source', {}).get('body_sha256') != original['source_body_sha256']
            or row.get('relocations') is not None):
        return False
    src = row['source']
    body = (ROOT / src['path']).read_bytes()[src['offset']:src['offset'] + src['length']]
    return (len(body) == src['length'] == original['end'] - original['start']
            and sha(body) == src['body_sha256'] == original['target_body_sha256'])


TARGET_OBSERVATIONS = 'RE-010-i3919-exchange-ownership-link-merge/observations.json'
TARGET_OBSERVATIONS_SHA256 = '3a66e02010f993b30f728fc69a63fce027b150e46d79445fa6fc61fa55498180'


def repeats_target_observation(path, row, original):
    """Recognize one pinned target-only instruction export, not source evidence."""
    if (path != HERE.parent / TARGET_OBSERVATIONS or not original
            or set(row) != {'start', 'end', 'rows'} or original['target'] != 'node115'):
        return False
    payload = path.read_bytes()
    if sha(payload) != TARGET_OBSERVATIONS_SHA256:
        return False
    doc = json.loads(payload)
    if doc['target_sha256'] != TARGET_SHA256 or row not in doc['windows']:
        return False
    if (int(row['start'], 16), int(row['end'], 16)) != (original['start'], original['end']):
        return False
    body = bytearray()
    for address, encoded, _ in row['rows']:
        if int(address, 16) != original['start'] + len(body):
            return False
        instruction = bytes.fromhex(encoded)
        if not instruction:
            return False
        body.extend(instruction)
    return (len(body) == original['end'] - original['start']
            and sha(body) == original['target_body_sha256'])


def load_occupied_intervals(originals=None):
    intervals = []
    owned = {}
    bw = load_registry(ROOT)
    placements = own_placements(ROOT, bw, WINDOW_PREFIX)
    repeats = owned_repeat_extents(ROOT, bw, WINDOW_PREFIX)
    for w in bw['windows']:
        if w.get('id', '').startswith(WINDOW_PREFIX):
            if w['target'] == 'node115':
                owned[w['start'], w['end']] = w
            continue
        intervals.append((w['start'], w['end']))
    wi_root = ROOT / 'research/work-items'
    own_dir_name = HERE.name
    for p in sorted(wi_root.glob('*/*.json')):
        if p.parent.name == own_dir_name or p.name == 'licenses.json':
            continue
        try:
            d = json.loads(p.read_text())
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
        same_target = isinstance(d, dict) and d.get('target_sha256') == TARGET_SHA256
        reader = (originals is not None and same_target and p.name == 'records.json'
                  and p.parent.name in READER_RECORDS
                  and sha(p.read_bytes()) == READER_RECORDS[p.parent.name])
        mutation = (same_target and p == wi_root / 'RE-006-node115-btree-mutation-byte-matches/records.json'
                    and sha(p.read_bytes()) == '406f1c0858507f544ebf8b6bdf1f3506a2d8bb4d983f31b953fa5caadc75ef3f')
        for w in rows:
            if is_target_disassembly(w):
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
                if originals is not None and repeats_target_observation(
                        p, w, originals.get((s, e))):
                    continue
                owner = owned.get((s, e))
                if originals is not None and repeats_helper_snapshot(
                        p, w, owner, originals.get((s, e))):
                    continue
                if reader and owner and repeats_reader_model(
                        w, d['models'][w['model']], owner, originals.get((s, e))):
                    continue
                if mutation and repeats_btree_drop(owner, w):
                    continue
                if ((same_target and repeats_owned_comparison(w, owner))
                        or (originals is not None and repeats_census_comparison(w, originals.get((s, e))))
                        or (originals is not None and repeats_registered_owner(w, owner, originals.get((s, e))))
                        or raw_length_mismatch(d, w, owner)
                        or repeats_owned_window(repeats, w, s, e)):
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
        *deps_dir.glob('*hl_w12_coll_bin*.rcgu.o'),
        *deps_dir.glob('*hl_w12_coll_lib*.rcgu.o'),
    })
    if not objs:
        raise SystemExit(f'No hl_w12_coll .rcgu.o files found in {deps_dir}')
    templates = {}
    for obj_p in objs:
        obj = obj_p.read_bytes()
        for names, body, rels in object_functions_xindex(obj):
            sym = next((n for n in names if classify_symbol(n) is not None), None)
            if not sym or len(body) < MIN_BYTES:
                continue
            rel_dicts = []
            masked = set()
            valid = True
            for r_off, r_typ, r_add in rels:
                if r_typ in (2, 4, 9, 19, 22, 41, 42):
                    w = 4
                elif r_typ == 1:
                    w = 8
                else:
                    valid = False
                    break
                rel_dicts.append({'offset': r_off, 'width': w, 'type': r_typ, 'addend': r_add})
                for k in range(r_off, min(r_off + w, len(body))):
                    masked.add(k)
            if not valid:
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
                dep, crate, fam = classify_symbol(sym)
                templates[key] = {
                    'symbol': re.sub(r'\.llvm\.\d+$', '', sym),
                    'dependency': dep,
                    'crate': crate,
                    'family': fam,
                    'body': body,
                    'relocations': rel_dicts,
                    'masked': masked,
                }
    return templates


def generate(deps_dir: Path):
    data = (ROOT / TARGET).read_bytes()
    if sha(data) != TARGET_SHA256:
        raise SystemExit('Target binary SHA-256 mismatch')
    text, _, _, loc_by_va, fdes, _ = load_node115_elf(data)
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
    rejected_loc = 0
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
            locs = check_location_proof(data, text, loc_by_va, s, rel_dicts)
            if locs is None:
                rejected_loc += 1
                continue
            matched[s] = (s, e, tpl, res, locs, sha(tgt))

    rows = sorted(matched.values(), key=lambda x: x[0])
    for i in range(1, len(rows)):
        if rows[i][0] < rows[i - 1][1]:
            raise SystemExit(f'Internal overlap at {rows[i][0]:#x}')

    bodies_buf = bytearray()
    body_index = {}
    windows = []
    by_dep = Counter()
    by_fam_w = Counter()
    by_fam_b = Counter()
    loc_proven_w = 0
    loc_proven_b = 0
    for s, e, tpl, res, locs, tsha in rows:
        body = tpl['body']
        bsha = sha(body)
        if bsha not in body_index:
            boff = len(bodies_buf)
            bodies_buf.extend(body)
            body_index[bsha] = (boff, len(body))
        boff, blen = body_index[bsha]
        nbytes = e - s
        by_dep[tpl['dependency']] += nbytes
        by_fam_w[tpl['family']] += 1
        by_fam_b[tpl['family']] += nbytes
        if locs:
            loc_proven_w += 1
            loc_proven_b += nbytes
        windows.append({
            'id': f'{WINDOW_PREFIX}{s:x}',
            'target': 'node115',
            'component': 'foundation',
            'dependency': tpl['dependency'],
            'crate': tpl['crate'],
            'crate_version': 'rustc-1.95.0-sysroot',
            'family': tpl['family'],
            'license': 'MIT OR Apache-2.0',
            'source_kind': 'sysroot-crate rebuild',
            'start': s,
            'end': e,
            'bytes': nbytes,
            'raw_equal_bytes': res['raw_equal_bytes'],
            'relocation_qualified': True,
            'target_body_sha256': tsha,
            'source_symbol': tpl['symbol'],
            'source_body_sha256': bsha,
            'source_body_offset': boff,
            'source_body_len': blen,
            'relocations': tpl['relocations'],
            'sysroot_locations': locs,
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
        'unique_templates': len(body_index),
        'bodies_bin_bytes': len(bodies_buf),
        'bodies_bin_sha256': sha(bytes(bodies_buf)),
        'direct_location_proven_windows': loc_proven_w,
        'direct_location_proven_bytes': loc_proven_b,
        'rejected_non_sysroot_location': rejected_loc,
        'by_dependency_bytes': dict(sorted(by_dep.items())),
        'by_family': {k: {'windows': by_fam_w[k], 'bytes': by_fam_b[k]} for k in sorted(by_fam_w)},
        'windows': windows,
    }
    (HERE / 'census.json').write_text(json.dumps(summary, separators=(',', ':')) + '\n')
    print(
        f'GENERATED: {len(windows):,} windows / {total_bytes:,} B '
        f'({raw_bytes:,}/{total_bytes:,} = {100 * raw_bytes / max(total_bytes, 1):.2f}% raw-equal), '
        f'{len(body_index)} unique templates, bodies.bin={len(bodies_buf):,} B, '
        f'loc_proven={loc_proven_w:,}w/{loc_proven_b:,}B, rejected_loc={rejected_loc}'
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
    text, _, _, loc_by_va, _, fde_by_start = load_node115_elf(data)
    t_va, t_off = text['address'], text['offset']
    doc = json.loads((HERE / 'census.json').read_text())
    occupied = load_occupied_intervals({(w['start'], w['end']): w for w in doc['windows']})
    bodies = (HERE / 'bodies.bin').read_bytes()
    if sha(bodies) != doc['bodies_bin_sha256'] or len(bodies) != doc['bodies_bin_bytes']:
        raise SystemExit('bodies.bin SHA-256/size mismatch')

    rebuilt_shas = None
    if rebuild:
        with tempfile.TemporaryDirectory(prefix='hl-w12-coll-') as td:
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
        cls = classify_symbol(w['source_symbol'])
        if cls is None or w['dependency'] != cls[0] or w['crate'] != cls[1] or w['component'] != 'foundation':
            raise SystemExit(f'Bad attribution/symbol on {wid}: {w["source_symbol"]}')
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
        masked = {k for r in rels for k in range(r['offset'], min(r['offset'] + r['width'], len(body)))}
        if len(body) < MIN_BYTES or len(body) - len(masked) < MIN_UNMASKED_BYTES or len(masked) * 2 > len(body):
            raise SystemExit(f'Mask/length gate failed on {wid}')
        tgt = data[t_off + (s - t_va):t_off + (e - t_va)]
        if sha(tgt) != w['target_body_sha256']:
            raise SystemExit(f'target_body_sha256 mismatch on {wid}')
        res = compare(body, tgt, rels)
        if not res['relocation_qualified'] or res['raw_equal_bytes'] != w['raw_equal_bytes']:
            raise SystemExit(f'byte_progress.compare failed on {wid}')
        locs = check_location_proof(data, text, loc_by_va, s, rels)
        if locs is None or locs != w['sysroot_locations']:
            raise SystemExit(f'Location ELF gate failed on {wid}')
        tot_b += e - s
        raw_b += res['raw_equal_bytes']

    if tot_b != doc['total_bytes'] or raw_b != doc['raw_equal_bytes']:
        raise SystemExit('Aggregate byte totals mismatch')
    print(
        f'PASS: {len(windows):,}/{len(windows):,} relocation-qualified & sysroot-Location-verified, '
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
