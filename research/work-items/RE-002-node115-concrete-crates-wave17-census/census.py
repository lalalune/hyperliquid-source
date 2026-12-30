#!/usr/bin/env python3
"""Match & verify rustc 1.95.0 workspace ThinLTO Wave-17 concrete vendor crates against node115.

Matches complete `.text` FDEs of unmodified crates.io concrete dependencies
(tokio 1.53.1, h2 0.3.26, hyper 0.14.29, http 0.2.12, bytes 1.11.1, futures-util 0.3.31,
rayon 1.10.0, rayon-core 1.12.1, crossbeam-deque 0.8.5, chrono 0.4.38, primitive-types 0.12.2,
and their direct transitive crates) compiled in a workspace `.rlib` + `bin` layout under
exact node #115 settings (`rustc 1.95.0`, `opt-level = 3`, `overflow-checks = true`,
`lto = "thin"`, `tikv-jemallocator = "=0.6.0"`).

Strictly dependency-tagged ONLY (`vendored-crates:<crate>`, `component: "foundation"`,
zero first-party credit, Wave-17 prefix `node115-conc-w17-`).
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
WINDOW_PREFIX = 'node115-conc-w17-'
HARNESS_DIR = 'harness'
MIN_BYTES = 64
MIN_UNMASKED_BYTES = 48

CRATE_RULES = [
    ('tokio', ('_ZN5tokio', 'tokio..'), ('vendored-crates:tokio', 'tokio', '1.53.1', 'MIT')),
    ('h2', ('_ZN2h2', 'h2..'), ('vendored-crates:h2', 'h2', '0.3.26', 'MIT')),
    ('hyper', ('_ZN5hyper', 'hyper..'), ('vendored-crates:hyper', 'hyper', '0.14.29', 'MIT')),
    ('http', ('_ZN4http', 'http..'), ('vendored-crates:http', 'http', '0.2.12', 'MIT OR Apache-2.0')),
    ('bytes', ('_ZN5bytes', 'bytes..'), ('vendored-crates:bytes', 'bytes', '1.11.1', 'MIT')),
    ('futures_util', ('_ZN12futures_util', 'futures_util..'), ('vendored-crates:futures-util', 'futures-util', '0.3.31', 'MIT OR Apache-2.0')),
    ('futures_channel', ('_ZN15futures_channel', 'futures_channel..'), ('vendored-crates:futures-channel', 'futures-channel', '0.3.31', 'MIT OR Apache-2.0')),
    ('futures_core', ('_ZN12futures_core', 'futures_core..'), ('vendored-crates:futures-core', 'futures-core', '0.3.31', 'MIT OR Apache-2.0')),
    ('rayon_core', ('_ZN10rayon_core', 'rayon_core..'), ('vendored-crates:rayon-core', 'rayon-core', '1.12.1', 'MIT OR Apache-2.0')),
    ('rayon', ('_ZN5rayon', 'rayon..'), ('vendored-crates:rayon', 'rayon', '1.10.0', 'MIT OR Apache-2.0')),
    ('crossbeam_deque', ('_ZN15crossbeam_deque', 'crossbeam_deque..'), ('vendored-crates:crossbeam-deque', 'crossbeam-deque', '0.8.5', 'MIT OR Apache-2.0')),
    ('crossbeam_epoch', ('_ZN15crossbeam_epoch', 'crossbeam_epoch..'), ('vendored-crates:crossbeam-epoch', 'crossbeam-epoch', '0.9.18', 'MIT OR Apache-2.0')),
    ('chrono', ('_ZN6chrono', 'chrono..'), ('vendored-crates:chrono', 'chrono', '0.4.38', 'MIT OR Apache-2.0')),
    ('primitive_types', ('_ZN15primitive_types', 'primitive_types..'), ('vendored-crates:primitive-types', 'primitive-types', '0.12.2', 'MIT OR Apache-2.0')),
    ('uint', ('_ZN4uint', 'uint..'), ('vendored-crates:uint', 'uint', '0.9.5', 'MIT OR Apache-2.0')),
    ('fixed_hash', ('_ZN10fixed_hash', 'fixed_hash..'), ('vendored-crates:fixed-hash', 'fixed-hash', '0.8.0', 'MIT OR Apache-2.0')),
    ('want', ('_ZN4want', 'want..'), ('vendored-crates:want', 'want', '0.3.1', 'MIT')),
    ('httparse', ('_ZN8httparse', 'httparse..'), ('vendored-crates:httparse', 'httparse', '1.9.4', 'MIT OR Apache-2.0')),
    ('mio', ('_ZN3mio', 'mio..'), ('vendored-crates:mio', 'mio', '1.1.0', 'MIT')),
    ('parking_lot', ('_ZN11parking_lot', 'parking_lot..'), ('vendored-crates:parking_lot', 'parking_lot', '0.12.5', 'MIT OR Apache-2.0')),
    ('rmp_serde', ('_ZN9rmp_serde', 'rmp_serde..'), ('vendored-crates:rmp-serde', 'rmp-serde', '1.3.0', 'MIT')),
    ('serde_json', ('_ZN10serde_json', 'serde_json..'), ('vendored-crates:serde_json', 'serde_json', '1.0.154', 'MIT OR Apache-2.0')),
    ('serde_core', ('_ZN10serde_core', 'serde_core..'), ('vendored-crates:serde_core', 'serde_core', '1.0.229', 'MIT OR Apache-2.0')),
    ('serde', ('_ZN5serde', 'serde..'), ('vendored-crates:serde', 'serde', '1.0.229', 'MIT OR Apache-2.0')),
]

sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402
from byte_progress import compare, load_registry  # noqa: E402
from census_evidence import is_target_disassembly, own_placements  # noqa: E402
from peer_comparisons import owned_bodies, repeats_body  # noqa: E402

# RE-010-alt-action-serializers lists these FDEs as its own Address and
# EthTxHash serializers, rebuilt from hex.rs stand-ins of impl-serde. The
# registry names those records under the Wave 17 windows (see
# named_placements); verify() re-derives from #115 that each FDE is an
# impl_fixed_hash_serde! body for a hash of this many bytes.
FIXED_HASH_SERIALIZERS = {
    0x24A57D0: 20, 0x24A5850: 20, 0x41FA0B0: 32, 0x41FA130: 32, 0x4200500: 20,
    0x4200580: 20, 0x537F700: 20, 0x537F780: 20, 0x57C10B0: 32,
}
IMPL_SERDE_TO_HEX_RAW = 0x2EABB50  # impl_serde::serialize::to_hex_raw (node115-vendor-2eabb50)
IMPL_SERDE_SOURCE = '/home/ubuntu/hl/code_Mainnet/z_vendor/impl-serde/src/serialize.rs'
IMPL_SERDE_TO_HEX_RAW_LINES = [41, 47, 52, 56, 57, 62]


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def classify_symbol(sym: str):
    if 'drop_in_place' in sym:
        return None
    if sym.startswith(('_ZN15hl_w17_conc_lib', '_ZN15hl_w17_conc_bin')):
        return None
    m_lt = re.match(r'^_ZN\d+_\$LT\$([^$]+)', sym)
    owner = m_lt.group(1) if m_lt else sym
    if owner.startswith(('hl_w17_conc_lib', 'hl_w17_conc_bin')):
        return None
    # Strip leading & / &mut / alloc..boxed..Box etc. only if clearly a crate impl
    for _name, (zn_pref, owner_pref), meta in CRATE_RULES:
        if sym.startswith(zn_pref) or owner.startswith(owner_pref):
            return meta
    return None


def object_functions_xindex(obj: bytes):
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
            flen, line, col = struct.unpack_from('<QII', data, dr_off + (off_va - dr_va) + 8)
            if 6 <= flen <= 220 and 1 <= line <= 50000 and 1 <= col <= 500 and ptr + flen <= ro_end:
                raw = data[ro_off + (ptr - ro_va):ro_off + (ptr - ro_va) + flen]
                if raw.endswith(b'.rs') and all(32 <= b < 127 for b in raw):
                    loc_by_va[off_va] = f"{raw.decode('ascii')}:{line}"
    _, fdes, _ = fde_extents(data)
    fde_by_start = {f['start']: f['end'] for f in fdes if f['section'] == '.text'}
    return text, rodata, datarelro, loc_by_va, fdes, fde_by_start


def is_first_party_location(loc: str) -> bool:
    return '/home/ubuntu/hl/' in loc and 'z_vendor/' not in loc


def check_location_proof(data: bytes, text: dict, loc_by_va: dict, start: int, relocations: list):
    t_va, t_off = text['address'], text['offset']
    locs = []
    for r in relocations:
        if r['type'] == 2:
            disp = struct.unpack_from('<i', data, t_off + (start - t_va) + r['offset'])[0]
            target_va = start + r['offset'] + disp - r['addend']
            loc = loc_by_va.get(target_va)
            if loc is not None:
                if is_first_party_location(loc):
                    return None
                locs.append(loc)
    return sorted(set(locs))


def named_placements(registry):
    """Peer records that the registry names as other candidates for a Wave 17 FDE.

    A registered window of this census can name another packet's placement for
    the same FDE in its prior_candidate chain. Only that record is exempt from
    the occupancy scan: the same pinned evidence file, the same FDE and target
    digest, the same source offset and body digest, and archived bytes in a
    pinned source file that hash to that digest. An equal body that the
    registry does not name stays occupied. This packet's own placements are
    not peer records. Keys are (file, start, end, source offset, source body
    digest).
    """
    pins = registry['evidence_sha256']
    files = {}

    def pinned(path):
        if path not in files:
            file = ROOT / path
            data = file.read_bytes() if file.is_file() else None
            files[path] = data if data is not None and sha(data) == pins.get(path) else None
        return files[path]

    result = set()
    for w in registry['windows']:
        if w.get('target') != 'node115' or not w['id'].startswith(WINDOW_PREFIX):
            continue
        prior = w.get('prior_candidate')
        while isinstance(prior, dict):
            source = prior.get('source') or {}
            off, digest, size = source.get('offset'), source.get('body_sha256'), w['end'] - w['start']
            if (all(prior.get(key) == w[key] for key in ('start', 'end', 'target_body_sha256'))
                    and isinstance(prior.get('evidence'), str) and Path(prior['evidence']).parent.name != HERE.name
                    and isinstance(source.get('path'), str)
                    and source.get('encoding') == 'binary' and type(off) is int and off >= 0
                    and pinned(prior['evidence']) is not None):
                data = pinned(source['path'])
                if data is not None and len(data) >= off + size and sha(data[off:off + size]) == digest:
                    result.add((ROOT / prior['evidence'], w['start'], w['end'], off, digest))
            prior = prior.get('prior_candidate')
    return result


def load_occupied_intervals(registry=None, exempted=None):
    """Merged intervals other packets hold; `exempted` collects the named peer FDEs skipped."""
    intervals = []
    bw = load_registry(ROOT) if registry is None else registry
    owned = owned_bodies(ROOT, WINDOW_PREFIX, bw)
    placements = own_placements(ROOT, bw, WINDOW_PREFIX)
    named = named_placements(bw)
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
            d = json.loads(p.read_text(encoding="utf-8"))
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
        for w in rows:
            if is_target_disassembly(w) or repeats_body(owned, d, w):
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
                # The Tokio driver and scheduler link three of our existing
                # FDEs. Only skip the digest-pinned record for this same body.
                if (isinstance(d, dict) and d.get('target_sha256') == TARGET_SHA256
                        and (p, w.get('id'), s, e, w.get('sha256')) in placements):
                    continue
                # Equal bodies do not settle ownership. Skip only a peer record
                # the registry names under the Wave 17 window for this FDE.
                if (isinstance(d, dict) and d.get('target_sha256') == TARGET_SHA256 and w.get('id') is None
                        and (p, s, e, w.get('source_offset'), w.get('source_body_sha256')) in named):
                    if exempted is not None:
                        exempted.add((s, e))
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


def rip_locations(data: bytes, text: dict, loc_by_va: dict, start: int, end: int):
    """Locations that rip-relative `lea` operands in a target FDE point at."""
    t_va, t_off = text['address'], text['offset']
    body = data[t_off + start - t_va:t_off + end - t_va]
    found = []
    for i in range(3, len(body) - 3):
        if body[i - 3] in (0x48, 0x4C) and body[i - 2] == 0x8D and body[i - 1] & 0xC7 == 0x05:
            va = start + i + 4 + struct.unpack_from('<i', body, i)[0]
            if va in loc_by_va:
                found.append(loc_by_va[va])
    return found


def verify_fixed_hash_identity(data: bytes, text: dict, loc_by_va: dict, fde_by_start: dict,
                               rows: dict, exempted: set) -> int:
    """Re-derive from #115 that the exempted peer records are impl-serde code.

    Each exempted FDE passes a 2 + 2N byte buffer, its N hash bytes and
    skip_leading_zero = false to impl-serde's to_hex_raw through the GOT, as
    impl_fixed_hash_serde! does, and cites no Location. to_hex_raw cites only
    impl-serde's serialize.rs. The stand-in records name their own hex.rs
    to_hex_raw for that GOT operand.
    """
    starts = sorted(start for start, _ in exempted)
    if starts != sorted(FIXED_HASH_SERIALIZERS):
        raise SystemExit(f'Exempted peer records are not the verified set: {[hex(s) for s in starts]}')
    rela = next(s for s in sections(data) if s['name'] == '.rela.dyn')
    relative = {}
    for pos in range(rela['offset'], rela['offset'] + rela['size'], 24):
        r_off, r_info, r_add = struct.unpack_from('<QQq', data, pos)
        if (r_info & 0xFFFFFFFF) == 8:
            relative[r_off] = r_add
    t_va, t_off = text['address'], text['offset']
    for start, size in sorted(FIXED_HASH_SERIALIZERS.items()):
        row = rows[start]
        body = data[t_off + start - t_va:t_off + row['end'] - t_va]
        calls = [r['offset'] for r in row['relocations'] if body[r['offset'] - 2:r['offset']] == b'\xff\x15']
        if len(calls) != 1:
            raise SystemExit(f'{start:#x}: expected one GOT call, found {len(calls)}')
        off = calls[0]
        slot = start + off + 4 + struct.unpack_from('<i', body, off)[0]
        args = b'\xbe' + (2 + 2 * size).to_bytes(4, 'little') + b'\xb9' + size.to_bytes(4, 'little') + b'\x45\x31\xc0'
        if relative.get(slot) != IMPL_SERDE_TO_HEX_RAW or body[off - 2 - len(args):off - 2] != args:
            raise SystemExit(f'{start:#x}: GOT call is not to_hex_raw(buffer of {2 + 2 * size}, {size} bytes, false)')
        if row['locations'] or rip_locations(data, text, loc_by_va, start, row['end']):
            raise SystemExit(f'{start:#x}: cites a Location')
    end = fde_by_start[IMPL_SERDE_TO_HEX_RAW]
    locations = rip_locations(data, text, loc_by_va, IMPL_SERDE_TO_HEX_RAW, end)
    if sorted(locations) != [f'{IMPL_SERDE_SOURCE}:{line}' for line in IMPL_SERDE_TO_HEX_RAW_LINES]:
        raise SystemExit(f'to_hex_raw {IMPL_SERDE_TO_HEX_RAW:#x} Locations differ: {locations}')
    return len(starts)


def overlaps_any(merged, s: int, e: int) -> bool:
    idx = bisect.bisect_right(merged, (s, float('inf')))
    if idx > 0 and merged[idx - 1][1] > s:
        return True
    if idx < len(merged) and merged[idx][0] < e:
        return True
    return False


def parse_templates_from_deps(deps_dir: Path):
    # Scan ALL final ThinLTO ELF .rcgu.o files emitted for hl_w17_conc_bin (includes all linked crates!)
    objs = sorted(deps_dir.glob('*hl_w17_conc_bin*.rcgu.o'))
    if not objs:
        raise SystemExit(f'No hl_w17_conc_bin .rcgu.o files found in {deps_dir}')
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
                if r_typ in (2, 4, 9, 41, 42):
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
                dep, crate, ver, lic = classify_symbol(sym)
                templates[key] = {
                    'symbol': re.sub(r'\.llvm\.\d+$', '', sym),
                    'dependency': dep,
                    'crate': crate,
                    'crate_version': ver,
                    'license': lic,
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
    by_crate_w = Counter()
    by_crate_b = Counter()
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
        by_crate_w[tpl['crate']] += 1
        by_crate_b[tpl['crate']] += nbytes
        if locs:
            loc_proven_w += 1
            loc_proven_b += nbytes
        windows.append({
            'id': f'{WINDOW_PREFIX}{s:x}',
            'target': 'node115',
            'component': 'foundation',
            'dependency': tpl['dependency'],
            'crate': tpl['crate'],
            'crate_version': tpl['crate_version'],
            'license': tpl['license'],
            'source_kind': 'published-crate rebuild',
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
        'unique_templates': len(body_index),
        'bodies_bin_bytes': len(bodies_buf),
        'bodies_bin_sha256': sha(bytes(bodies_buf)),
        'direct_location_proven_windows': loc_proven_w,
        'direct_location_proven_bytes': loc_proven_b,
        'rejected_first_party_location': rejected_loc,
        'by_crate': {k: {'windows': by_crate_w[k], 'bytes': by_crate_b[k]} for k in sorted(by_crate_w)},
        'windows': windows,
    }
    (HERE / 'census.json').write_text(json.dumps(summary, separators=(',', ':')) + '\n', encoding="utf-8")
    print(
        f'GENERATED: {len(windows):,} windows / {total_bytes:,} B '
        f'({raw_bytes:,}/{total_bytes:,} = {100 * raw_bytes / max(total_bytes, 1):.2f}% raw-equal), '
        f'{len(body_index)} unique templates, bodies.bin={len(bodies_buf):,} B, '
        f'loc_proven={loc_proven_w:,}w/{loc_proven_b:,}B, rejected_fp_loc={rejected_loc}'
    )
    print('by_crate:', {k: {'windows': by_crate_w[k], 'bytes': by_crate_b[k]} for k in sorted(by_crate_w)})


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
    registry = load_registry(ROOT)
    exempted = set()
    load_occupied_intervals(registry, exempted)   # names the peer records the identity check below re-derives
    # The registry is the only place where coverage is claimed. Later packets may list or re-place the same
    # functions in their own JSON, so only registered windows count here, whatever id they now carry.
    registered = [w for w in registry['windows'] if w['target'] == 'node115']

    doc = json.loads((HERE / 'census.json').read_text(encoding="utf-8"))
    bodies = (HERE / 'bodies.bin').read_bytes()
    if sha(bodies) != doc['bodies_bin_sha256'] or len(bodies) != doc['bodies_bin_bytes']:
        raise SystemExit('bodies.bin SHA-256/size mismatch')

    rebuilt_shas = None
    if rebuild:
        with tempfile.TemporaryDirectory(prefix='hl-w17-conc-') as td:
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
        held = [x for x in registered if x['start'] < e and s < x['end']]
        if (len(held) != 1 or (held[0]['start'], held[0]['end'], held[0]['component']) != (s, e, 'foundation')
                or 'dependency' not in held[0]):   # RE-001-node115-foundation-hour moved 0x155c410 to rust-core
            raise SystemExit(f'Window {wid} ({s:#x}..{e:#x}) is not held by one dependency window: '
                             f'{[(x["id"], x.get("dependency")) for x in held]}')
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
        if locs is None or locs != w['locations']:
            raise SystemExit(f'Location ELF gate failed on {wid}')
        tot_b += e - s
        raw_b += res['raw_equal_bytes']

    if tot_b != doc['total_bytes'] or raw_b != doc['raw_equal_bytes']:
        raise SystemExit('Aggregate byte totals mismatch')
    named = verify_fixed_hash_identity(data, text, loc_by_va, fde_by_start,
                                       {w['start']: w for w in windows}, exempted)
    print(
        f'PASS: {len(windows):,}/{len(windows):,} relocation-qualified & Location-audited, '
        f'{tot_b:,} B ({raw_b:,}/{tot_b:,} = {100 * raw_b / max(tot_b, 1):.2f}% raw-equal), '
        f'0 first-party leakage, 0 overlaps, rebuild={rebuild}'
    )
    print(
        f'PASS: {named} registry-named peer records are impl_fixed_hash_serde! bodies calling impl-serde '
        f'to_hex_raw {IMPL_SERDE_TO_HEX_RAW:#x} through the GOT; 0 Locations'
    )


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--generate', type=Path, help='Generate census.json and bodies.bin from compiled deps dir')
    ap.add_argument('--verify', action='store_true', help='Verify committed census.json and bodies.bin')
    ap.add_argument('--rebuild', action='store_true', help='Rebuild harness offline during verification')
    args = ap.parse_args()
    if args.generate:
        generate(args.generate)
    else:
        verify(rebuild=args.rebuild)


if __name__ == '__main__':
    main()
