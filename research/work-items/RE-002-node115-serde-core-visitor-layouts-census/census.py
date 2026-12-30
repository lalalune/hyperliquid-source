#!/usr/bin/env python3
"""Match & verify rustc 1.95.0 ThinLTO dual-authenticated serde_core Visitor layout variants against node115.

Extends Wave 10's `RE-002-node115-serde-core-visitor-defaults-census` (`node115-serde-core-vis-*`)
across `Result<Self::Value, rmp_serde::decode::Error>` niche/discriminant/alignment return layouts
(`Vec`/`Option<Vec>` `0x8000_0000_0000_0000+K` cap niches, multi-variant enum discriminant tags,
`NonNull`/`Box`/`NonZeroU32` zero niches, `bool` niches, `align(16)`/`align(32)` `sret` offsets,
and unit/ZST `Error`-niche returns) compiled under exact node #115 settings:
  rustc 1.95.0 (59807616e 2026-04-14), x86_64-unknown-linux-gnu,
  opt-level = 3, overflow-checks = true, lto = "thin",
  tikv-jemallocator = "=0.6.0", serde = "=1.0.229", rmp-serde = "=1.3.0".

Every admitted window is strictly dependency-tagged ONLY (`vendored-crates:serde_core`,
`component: "foundation"`, zero first-party credit) and satisfies ALL airtight dual-target ELF gates:
  1. Unmodified crates.io `serde_core 1.0.229` (`MIT OR Apache-2.0`, `licenses.json`);
     zero harness tokens, zero `drop_in_place` glue, defining symbol strictly
     `_ZN10serde_core2de7Visitor*`.
  2. Complete `.eh_frame` `.text` FDE extent in `artifacts/node/115/hl-node`,
     length >= 32 bytes, unmasked bytes >= 16, relocation-masked bytes * 2 <= length,
     and 100% strict relocation-qualified via `tools/byte_progress.compare`
     (zero relaxations).
  3. Dual-relocation ELF authentication:
     (a) PC32 relocation resolves to a `.data.rel.ro` `dyn serde_core::de::Expected`
         vtable whose `.rela.dyn` slot 3 (`vtable_va + 24`) resolves to `.text`
         `Expected::fmt` -> `.rodata` expected string.
     (b) EVERY PLT32 `call`/`jmp` relocation inside the FDE resolves strictly to
         an authenticated `154 B` `<rmp_serde::decode::Error as serde_core::de::Error>::custom`
         FDE independently verified against unmodified crates.io `rmp-serde 1.3.0`
         (`MIT OR Apache-2.0`) via `tools/byte_progress.compare` (zero unverified callees).
  4. Zero overlap internally, with live Wave-10 `research/byte-windows.json`, and
     across all committed sibling packets (including `RE-002-node115-serde-core-visitor-defaults-census`).

Usage (repository root):
  Generate:
    PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-002-node115-serde-core-visitor-layouts-census/census.py --generate <deps-dir>
  Verify (default):
    PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-002-node115-serde-core-visitor-layouts-census/census.py --verify
    PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-002-node115-serde-core-visitor-layouts-census/census.py --verify --rebuild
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

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
TARGET = 'artifacts/node/115/hl-node'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
WINDOW_PREFIX = 'node115-serde-core-vis2-'
HARNESS_DIR = 'harness'
BIN_NAMES = ('hl_node115_serde_vis_w2', 'hl_node115_serde_vis_w2_err')
MIN_BYTES = 32
MIN_UNMASKED_BYTES = 16

sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402
from byte_progress import compare, load_registry  # noqa: E402
sys.path.insert(0, str(HERE.parent / 'RE-002-node115-ser-encode-wave14-census/visitor-overlap'))
from visitor_evidence import VisitorEvidence  # noqa: E402


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def object_functions_xindex(obj: bytes):
    """ELF64 .o parser supporting >65280 sections (SHN_XINDEX / SHT_SYMTAB_SHNDX)."""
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


def resolve_expected_vtable(data: bytes, text: dict, rodata: dict, datarelro: dict, rel_map: dict, fde_by_start: dict, vva: int):
    dr_va, dr_sz = datarelro['address'], datarelro['size']
    ro_va, ro_off, ro_end = rodata['address'], rodata['offset'], rodata['address'] + rodata['size']
    t_va, t_off = text['address'], text['offset']
    if not (dr_va <= vva <= dr_va + dr_sz - 32):
        return None
    fmt_va = rel_map.get(vva + 24)
    if fmt_va is None or fmt_va not in fde_by_start:
        return None
    fe = fde_by_start[fmt_va]
    fn = fe - fmt_va
    if not (16 <= fn <= 80):
        return None
    fb = data[t_off + fmt_va - t_va:t_off + fe - t_va]
    for idx_b in (b'\x48\x8d\x35', b'\x48\x8d\x15'):
        pos = fb.find(idx_b)
        if pos != -1 and pos + 12 <= fn:
            disp = struct.unpack_from('<i', fb, pos + 3)[0]
            pva = fmt_va + pos + 7 + disp
            for off_len in (pos + 7, pos - 5):
                if 0 <= off_len and off_len + 5 <= fn and fb[off_len] in (0xba, 0xb9):
                    slen = struct.unpack_from('<I', fb, off_len + 1)[0]
                    if 4 <= slen <= 120 and ro_va <= pva <= ro_end - slen:
                        raw = data[ro_off + pva - ro_va:ro_off + pva - ro_va + slen]
                        if all(32 <= c <= 126 for c in raw):
                            return {'vtable_va': vva, 'fmt_va': fmt_va, 'expected': raw.decode('ascii')}
    for i in range(fn - 5):
        if fb[i] in (0xe8, 0xe9):
            cva = fmt_va + i + 5 + struct.unpack_from('<i', fb, i + 1)[0]
            if cva in fde_by_start and (fde_by_start[cva] - cva) <= 40:
                cb = data[t_off + cva - t_va:t_off + fde_by_start[cva] - t_va]
                pos = cb.find(b'\x48\x8d\x35')
                if pos != -1 and pos + 12 <= len(cb) and cb[pos + 7] == 0xba:
                    disp = struct.unpack_from('<i', cb, pos + 3)[0]
                    slen = struct.unpack_from('<I', cb, pos + 8)[0]
                    pva = cva + pos + 7 + disp
                    if 4 <= slen <= 120 and ro_va <= pva <= ro_end - slen:
                        raw = data[ro_off + pva - ro_va:ro_off + pva - ro_va + slen]
                        if all(32 <= c <= 126 for c in raw):
                            return {'vtable_va': vva, 'fmt_va': fmt_va, 'expected': raw.decode('ascii')}
    return None


def _parse_int(v):
    if isinstance(v, int):
        return v
    if isinstance(v, str):
        try:
            return int(v, 16) if v.startswith(('0x', '0X')) else int(v)
        except ValueError:
            return None
    return None


def collect_peer_intervals():
    registry = load_registry(ROOT)
    readers = VisitorEvidence(ROOT, HERE, registry, WINDOW_PREFIX)
    # Include sharded owners as well as the top-level register.
    intervals = [(w['start'], w['end']) for w in registry['windows']
                 if w['target'] == 'node115' and not w['id'].startswith(WINDOW_PREFIX)]
    for pat in ('*/records.json', '*/census.json'):
        for rec_file in sorted((ROOT / 'research/work-items').glob(pat)):
            if rec_file.parent.resolve() == HERE.resolve():
                continue
            try:
                raw = rec_file.read_bytes()
                d = json.loads(raw)
            except Exception:
                continue
            rows = d if isinstance(d, list) else d.get('windows', d.get('records', []))
            if not isinstance(rows, list):
                continue
            repeated = readers.repeats(rec_file, raw, d)
            for index, r in enumerate(rows):
                if index in repeated or not isinstance(r, dict):
                    continue
                v = _parse_int(r.get('start_va', r.get('start', r.get('vaddr'))))
                if v is None:
                    continue
                sz = _parse_int(r.get('size', r.get('size_bytes', r.get('bytes'))))
                if sz is None:
                    e = _parse_int(r.get('end_va', r.get('end')))
                    if e is not None:
                        sz = e - v
                if sz is not None and sz > 0:
                    intervals.append((v, v + sz))
    return intervals


def _build_merged(intervals):
    intervals = sorted(intervals)
    merged = []
    for a, b in intervals:
        if merged and a <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], b))
        else:
            merged.append((a, b))
    return merged, [a for a, _ in merged]


def _overlaps(merged, starts, s, e):
    i = bisect.bisect_right(starts, s)
    if i > 0 and merged[i - 1][1] > s:
        return True
    if i < len(merged) and merged[i][0] < e:
        return True
    return False


def lock_package_entry(lock_path: Path, pkg_name: str):
    text = lock_path.read_text(encoding="utf-8")
    for block in text.split('[[package]]')[1:]:
        m = re.search(r'^name = "([^"]+)"', block, re.M)
        if m and m.group(1) == pkg_name:
            ver = re.search(r'^version = "([^"]+)"', block, re.M).group(1)
            src = re.search(r'^source = "([^"]+)"', block, re.M)
            chk = re.search(r'^checksum = "([^"]+)"', block, re.M)
            return ver, (src and src.group(1)), (chk and chk.group(1))
    raise AssertionError(f'{pkg_name} missing in {lock_path}')


def is_allowed_visitor_default_symbol(sym: str) -> bool:
    if 'drop_in_place' in sym or 'hl_node115_' in sym:
        return False
    return sym.startswith('_ZN10serde_core2de7Visitor')


def is_allowed_error_ctor_symbol(sym: str) -> bool:
    if 'drop_in_place' in sym or 'hl_node115_' in sym:
        return False
    return 'rmp_serde..decode..Error' in sym and 'serde_core..de..Error' in sym and '6custom' in sym


def verify_dual_proof(
    data: bytes,
    text: dict,
    rodata: dict,
    datarelro: dict,
    rel_map: dict,
    fde_by_start: dict,
    auth_callees: set,
    va: int,
    tgt: bytes,
    rel: list,
    vtable_proof: dict,
    callees: list,
    vtable_cache: dict = None,
) -> bool:
    n = len(tgt)
    pc32_targets = set()
    actual_callees = []
    for item in rel:
        o, rt, add = item['offset'], item['kind'], item['addend']
        if o + 4 > n:
            return False
        tva = va + o - add + struct.unpack_from('<i', tgt, o)[0]
        if rt == 2:
            pc32_targets.add(tva)
        elif rt == 4:
            actual_callees.append(tva)
    if not actual_callees or actual_callees != callees:
        return False
    if not all(c in auth_callees for c in actual_callees):
        return False
    vva = vtable_proof.get('vtable_va')
    if vva not in pc32_targets:
        return False
    if vtable_cache is not None and vva in vtable_cache:
        vp = vtable_cache[vva]
    else:
        vp = resolve_expected_vtable(data, text, rodata, datarelro, rel_map, fde_by_start, vva)
        if vtable_cache is not None:
            vtable_cache[vva] = vp
    return vp is not None and vp['fmt_va'] == vtable_proof.get('fmt_va') and vp['expected'] == vtable_proof.get('expected')


def generate(deps: Path):
    data = (ROOT / TARGET).read_bytes()
    if sha(data) != TARGET_SHA256:
        raise AssertionError('target node115 SHA-256 mismatch')
    text, rodata, datarelro, rel_map, fdes, fde_by_start = load_node115_elf(data)
    starts_cnt = {}
    for f in fdes:
        starts_cnt[f['start']] = starts_cnt.get(f['start'], 0) + 1

    registry = json.loads((ROOT / 'research/byte-windows.json').read_text(encoding="utf-8"))
    taken = [
        (w['start'], w['end'])
        for w in registry['windows']
        if w['target'] == 'node115' and not w['id'].startswith(WINDOW_PREFIX)
    ]
    taken.extend(collect_peer_intervals())
    merged, m_starts = _build_merged(taken)

    by_len = {}
    all_by_len = {}
    for f in fdes:
        if f['section'] == '.text' and starts_cnt[f['start']] == 1:
            n = f['end'] - f['start']
            if n < MIN_BYTES:
                continue
            off = text['offset'] + f['start'] - text['address']
            body_t = data[off:off + n]
            all_by_len.setdefault(n, []).append((f['start'], body_t))
            if not _overlaps(merged, m_starts, f['start'], f['end']):
                by_len.setdefault(n, []).append((f['start'], body_t))

    lp = HERE / HARNESS_DIR / 'Cargo.lock'
    lockfiles = [{'path': str(lp.relative_to(ROOT)), 'sha256': sha(lp.read_bytes())}]
    sc_ver, sc_src, sc_chk = lock_package_entry(lp, 'serde_core')
    rmp_ver, rmp_src, rmp_chk = lock_package_entry(lp, 'rmp-serde')

    vis_cands = {}
    err_cands = {}
    for bin_name in BIN_NAMES:
        cgus = [p for p in sorted(deps.glob(f'{bin_name}-*.rcgu.o')) if not p.name.endswith('.rcgu.o.rcgu.o')]
        for obj_path in cgus:
            obj = obj_path.read_bytes()
            if obj[:4] != b'\x7fELF':
                continue
            for symbols, body, rel in object_functions_xindex(obj):
                sym = symbols[0]
                n = len(body)
                if n < MIN_BYTES:
                    continue
                k = sha(body)
                if is_allowed_visitor_default_symbol(sym) and n in by_len:
                    if k not in vis_cands:
                        vis_cands[k] = (sym, body, rel, HARNESS_DIR, bin_name, obj_path.name)
                elif is_allowed_error_ctor_symbol(sym) and n in all_by_len:
                    if k not in err_cands:
                        err_cands[k] = (sym, body, rel, HARNESS_DIR, bin_name, obj_path.name)

    auth_callees = {}
    for k, (sym, body, rel, hdir, bin_name, cgu) in err_cands.items():
        n = len(body)
        rel_rows = [{'offset': o, 'kind': t, 'width': 4, 'addend': a} for o, t, a in rel]
        for va, target in all_by_len[n]:
            if va in auth_callees:
                continue
            cmp = compare(body, target, rel_rows)
            if cmp['relocation_qualified'] and not cmp.get('relaxations'):
                auth_callees[va] = {
                    'va': va,
                    'end': va + n,
                    'bytes': n,
                    'symbol': sym,
                    'crate': 'rmp-serde',
                    'version': rmp_ver,
                    'harness': hdir,
                    'cgu': cgu,
                    'source_body': body,
                    'source_body_sha256': k,
                    'target_body_sha256': sha(target),
                    'relocations': rel_rows,
                }
    auth_callee_vas = set(auth_callees)

    vtable_cache = {}
    claimed = {}
    records = []
    for k, (sym, body, rel, hdir, bin_name, cgu) in vis_cands.items():
        n = len(body)
        rel_mask = bytearray(n)
        for o, _, _ in rel:
            for j in range(o, min(n, o + 4)):
                rel_mask[j] = 1
        masked_n = sum(rel_mask)
        if masked_n * 2 > n or (n - masked_n) < MIN_UNMASKED_BYTES:
            continue
        bs = bl = cs = cl = 0
        for i, mv in enumerate(rel_mask):
            if mv == 0:
                if cl == 0:
                    cs = i
                cl += 1
                if cl > bl:
                    bs, bl = cs, cl
            else:
                cl = 0
        if bl < 6:
            continue
        needle = body[bs:bs + bl]
        rel_rows = [{'offset': o, 'kind': t, 'width': 4, 'addend': a} for o, t, a in rel]
        for va, target in by_len[n]:
            if va in claimed or target[bs:bs + bl] != needle:
                continue
            if any(rel_mask[i] == 0 and target[i] != body[i] for i in range(n)):
                continue
            vp = None
            callees = []
            for o, rt, add in rel:
                if o + 4 > n:
                    continue
                tva = va + o - add + struct.unpack_from('<i', target, o)[0]
                if rt == 2 and vp is None:
                    if tva in vtable_cache:
                        vp = vtable_cache[tva]
                    else:
                        vp = resolve_expected_vtable(data, text, rodata, datarelro, rel_map, fde_by_start, tva)
                        vtable_cache[tva] = vp
                elif rt == 4:
                    callees.append(tva)
            if vp is None or not callees or not all(c in auth_callee_vas for c in callees):
                continue
            cmp = compare(body, target, rel_rows)
            if not cmp['relocation_qualified'] or cmp.get('relaxations'):
                continue
            rec = {
                'symbol': sym,
                'cgu': cgu,
                'bin_name': bin_name,
                'harness': hdir,
                'dependency': 'vendored-crates',
                'crate': 'serde_core',
                'candidate_versions': [sc_ver],
                'vtable_proof': vp,
                'callees': callees,
                'start': va,
                'end': va + n,
                'bytes': n,
                'target_body_sha256': sha(target),
                'source_body': body,
                'source_body_sha256': k,
                'raw_equal': target == body,
                'relocations': rel_rows,
            }
            claimed[va] = rec
            records.append(rec)

    records.sort(key=lambda r: (r['start'], r['end']))
    for a, b in zip(records, records[1:]):
        if b['start'] < a['end']:
            raise AssertionError(f"internal overlap at 0x{b['start']:x} < 0x{a['end']:x}")

    blob = bytearray()
    body_offsets = {}

    def intern_body(body_sha: str, body: bytes) -> int:
        if body_sha not in body_offsets:
            body_offsets[body_sha] = len(blob)
            blob.extend(body)
        return body_offsets[body_sha]

    used_callees = {c for r in records for c in r['callees']}
    auth_callee_rows = []
    for va in sorted(used_callees):
        row = dict(auth_callees[va])
        b = row.pop('source_body')
        row['source_offset'] = intern_body(row['source_body_sha256'], b)
        auth_callee_rows.append(row)

    for r in records:
        b = r.pop('source_body')
        r['source_offset'] = intern_body(r['source_body_sha256'], b)

    (HERE / 'bodies.bin').write_bytes(blob)

    by_method = {}
    for r in records:
        m = r['symbol'].rsplit('17h', 1)[0].split('7Visitor')[-1]
        m = re.sub(r'^\d+', '', m)
        e = by_method.setdefault(m, {'windows': 0, 'bytes': 0})
        e['windows'] += 1
        e['bytes'] += r['bytes']

    out = {
        'schema_version': 1,
        'task': 'RE-002',
        'window_prefix': WINDOW_PREFIX,
        'target': {'path': TARGET, 'sha256': sha(data)},
        'toolchain': {
            'rustc': '1.95.0 (59807616e 2026-04-14)',
            'target_triple': 'x86_64-unknown-linux-gnu',
            'profile': 'opt-level=3 overflow-checks=true lto=thin global_allocator=tikv-jemallocator',
        },
        'lockfiles': lockfiles,
        'lock_packages': {
            f'serde_core {sc_ver}': {'source': sc_src, 'checksum': sc_chk},
            f'rmp-serde {rmp_ver}': {'source': rmp_src, 'checksum': rmp_chk},
        },
        'bodies': {'path': 'bodies.bin', 'bytes': len(blob), 'unique_bodies': len(body_offsets), 'sha256': sha(blob)},
        'authenticated_callees': auth_callee_rows,
        'summary': {
            'total_windows': len(records),
            'total_bytes': sum(r['bytes'] for r in records),
            'raw_equal_windows': sum(int(r['raw_equal']) for r in records),
            'relaxed_windows': 0,
            'unique_compiled_bodies': len({r['source_body_sha256'] for r in records}),
            'unique_expected_vtables': len({r['vtable_proof']['vtable_va'] for r in records}),
            'authenticated_error_callees': len(auth_callee_rows),
            'by_method': dict(sorted(by_method.items(), key=lambda kv: (-kv[1]['bytes'], kv[0]))),
            'by_dependency': {
                'vendored-crates': {
                    'windows': len(records),
                    'bytes': sum(r['bytes'] for r in records),
                    'raw_equal_windows': sum(int(r['raw_equal']) for r in records),
                }
            },
            'by_crate': {
                'vendored-crates:serde_core': {
                    'windows': len(records),
                    'bytes': sum(r['bytes'] for r in records),
                    'raw_equal_windows': sum(int(r['raw_equal']) for r in records),
                }
            },
        },
        'records': records,
    }
    (HERE / 'census.json').write_text(json.dumps(out, separators=(',', ':')) + '\n', encoding="utf-8")
    print(json.dumps(out['summary'], indent=1))


def rebuild_and_verify(census: dict) -> None:
    env = os.environ.copy()
    env['CARGO_BUILD_JOBS'] = env.get('CARGO_BUILD_JOBS', '4')
    env['RUSTFLAGS'] = '-C save-temps'
    reuse = env.get('VIS2_REUSE_TARGET_DIR')
    tmp_ctx = None
    if reuse:
        target_dir = Path(reuse)
    else:
        tmp_ctx = tempfile.TemporaryDirectory(prefix='serde-vis2-rebuild-')
        target_dir = Path(tmp_ctx.name)
    env['CARGO_TARGET_DIR'] = str(target_dir)
    try:
        subprocess.run(
            [
                'cargo', '+1.95.0', 'build', '--offline', '--locked', '--release',
                '--target', 'x86_64-unknown-linux-gnu',
                '--manifest-path', str(HERE / HARNESS_DIR / 'Cargo.toml'),
            ],
            cwd=str(ROOT),
            env=env,
            check=True,
            stdout=subprocess.DEVNULL,
        )
        deps_dir = target_dir / 'x86_64-unknown-linux-gnu/release/deps'
        rebuilt: dict[str, set[str]] = {}
        for bin_name in BIN_NAMES:
            for obj_path in sorted(deps_dir.glob(f'{bin_name}-*.rcgu.o')):
                if obj_path.name.endswith('.rcgu.o.rcgu.o'):
                    continue
                obj = obj_path.read_bytes()
                if obj[:4] != b'\x7fELF':
                    continue
                for symbols, body, _ in object_functions_xindex(obj):
                    bsha = sha(body)
                    for sym in symbols:
                        rebuilt.setdefault(sym, set()).add(bsha)
        for c in census['authenticated_callees']:
            if c['source_body_sha256'] not in rebuilt.get(c['symbol'], set()):
                raise AssertionError(f"rebuild missed error callee {c['symbol']} ({hex(c['va'])})")
        needed_bodies = {(r['symbol'], r['source_body_sha256']) for r in census['records']}
        for sym, bsha in needed_bodies:
            if bsha not in rebuilt.get(sym, set()):
                raise AssertionError(f"rebuild missed visitor body {sym} ({bsha[:12]})")
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


def verify(rebuild: bool = False):
    census = json.loads((HERE / 'census.json').read_text(encoding="utf-8"))
    bodies = (HERE / 'bodies.bin').read_bytes()
    data = (ROOT / TARGET).read_bytes()
    if sha(data) != TARGET_SHA256 or sha(data) != census['target']['sha256']:
        raise AssertionError('target node115 SHA-256 mismatch')
    if sha(bodies) != census['bodies']['sha256'] or len(bodies) != census['bodies']['bytes']:
        raise AssertionError('bodies.bin digest/size mismatch')
    for lf in census['lockfiles']:
        if sha((ROOT / lf['path']).read_bytes()) != lf['sha256']:
            raise AssertionError(f"lockfile digest mismatch: {lf['path']}")

    licenses = json.loads((HERE / 'licenses.json').read_text(encoding="utf-8"))
    missing_lic = set(census['lock_packages']) - set(licenses)
    if missing_lic:
        raise AssertionError(f'missing license entries: {sorted(missing_lic)}')

    text, rodata, datarelro, rel_map, fdes, fde_by_start = load_node115_elf(data)
    fde_map = {(f['start'], f['end']) for f in fdes if f['section'] == '.text'}

    auth_callee_vas = set()
    for c in census['authenticated_callees']:
        va, end = c['va'], c['end']
        n = end - va
        if (va, end) not in fde_map or not is_allowed_error_ctor_symbol(c['symbol']):
            raise AssertionError(f'invalid authenticated callee at 0x{va:x}')
        src = bodies[c['source_offset']:c['source_offset'] + n]
        if sha(src) != c['source_body_sha256']:
            raise AssertionError(f'callee source sha mismatch at 0x{va:x}')
        off = text['offset'] + va - text['address']
        tgt = data[off:off + n]
        if sha(tgt) != c['target_body_sha256']:
            raise AssertionError(f'callee target sha mismatch at 0x{va:x}')
        cmp = compare(src, tgt, c['relocations'])
        if not cmp['relocation_qualified'] or cmp.get('relaxations'):
            raise AssertionError(f'callee compare failed at 0x{va:x}')
        auth_callee_vas.add(va)

    vtable_cache = {}
    seen = []
    total_bytes = 0
    for rec in census['records']:
        start, end = rec['start'], rec['end']
        n = end - start
        if n < MIN_BYTES or n != rec['bytes'] or (start, end) not in fde_map:
            raise AssertionError(f'invalid FDE at 0x{start:x}')
        if rec['dependency'] != 'vendored-crates' or rec['crate'] != 'serde_core':
            raise AssertionError(f'invalid dependency/crate at 0x{start:x}')
        if not is_allowed_visitor_default_symbol(rec['symbol']):
            raise AssertionError(f"disallowed symbol {rec['symbol']}")
        src = bodies[rec['source_offset']:rec['source_offset'] + n]
        if sha(src) != rec['source_body_sha256']:
            raise AssertionError(f'source sha mismatch at 0x{start:x}')
        off = text['offset'] + start - text['address']
        tgt = data[off:off + n]
        if sha(tgt) != rec['target_body_sha256']:
            raise AssertionError(f'target sha mismatch at 0x{start:x}')
        cmp = compare(src, tgt, rec['relocations'])
        if not cmp['relocation_qualified'] or cmp['raw_equal'] != rec['raw_equal'] or cmp.get('relaxations'):
            raise AssertionError(f'compare failed at 0x{start:x}')
        if cmp['relocation_bytes'] * 2 > n or (n - cmp['relocation_bytes']) < MIN_UNMASKED_BYTES:
            raise AssertionError(f'mask density gate failed at 0x{start:x}')
        if not verify_dual_proof(
            data, text, rodata, datarelro, rel_map, fde_by_start, auth_callee_vas,
            start, tgt, rec['relocations'], rec['vtable_proof'], rec['callees'], vtable_cache
        ):
            raise AssertionError(f'dual ELF proof failed at 0x{start:x}')
        seen.append((start, end))
        total_bytes += n

    seen.sort()
    for a, b in zip(seen, seen[1:]):
        if b[0] < a[1]:
            raise AssertionError(f'internal overlap at 0x{b[0]:x} < 0x{a[1]:x}')
    if total_bytes != census['summary']['total_bytes'] or len(seen) != census['summary']['total_windows']:
        raise AssertionError('summary totals mismatch')
    if rebuild:
        rebuild_and_verify(census)
    print(
        f"VERIFIED RE-002-node115-serde-core-visitor-layouts-census: {len(seen)} windows, "
        f"{total_bytes:,} bytes, {len(auth_callee_vas)} authenticated error callees, "
        f"{census['summary']['unique_expected_vtables']} unique dyn Expected vtables, "
        f"rebuild={rebuild}, 0 relaxed"
    )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--generate', type=Path, help='Generate census.json & bodies.bin from deps dir')
    parser.add_argument('--verify', action='store_true', help='Verify committed packet against node115')
    parser.add_argument('--rebuild', action='store_true', help='Rebuild locked harness offline and verify')
    args = parser.parse_args()
    if args.generate is not None:
        generate(args.generate)
    else:
        verify(rebuild=args.rebuild)


if __name__ == '__main__':
    main()
