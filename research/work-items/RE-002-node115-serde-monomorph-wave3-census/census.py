"""Match rustc 1.95.0 ThinLTO + tikv-jemallocator ELF-proven serde & serde_json monomorphizations against node115.

Matches complete `.text` FDEs of unmodified crates.io `serde 1.0.229` and
`serde_json 1.0.154` monomorphizations (`ContentDeserializer<E>::deserialize_*`,
`EnumDeserializer<E>::variant_seed`, `VariantAccess<R>::variant_seed`,
`UnitVariantAccess<R>::variant_seed`, `VariantDeserializer<E>::*`,
`MapAccess`/`SeqAccess`) compiled under `rustc 1.95.0`, `opt-level = 3`,
`overflow-checks = true`, `lto = "thin"`, `tikv-jemallocator = "=0.6.0"`,
`serde = "=1.0.229"`, `serde_json = "=1.0.154"`, `rmp-serde = "=1.3.0"`.

Every admitted window is dependency-tagged ONLY (`vendored-crates:serde` or
`vendored-crates:serde_json`, zero first-party credit) and satisfies ALL
adversarial gates:
  1. Unmodified crates.io `serde 1.0.229` / `serde_json 1.0.154`
     (`MIT OR Apache-2.0`, `licenses.json`); zero harness tokens, zero
     `drop_in_place` glue, defining symbol strictly under `serde::private::de::content::*`
     or `serde_json::de::*`.
  2. Complete `.eh_frame` `.text` FDE extent in `artifacts/node/115/hl-node`,
     length >= 32 bytes, relocation-masked bytes <= length / 2, and 100%
     relocation-qualified via `tools/byte_progress.compare` (zero relaxations).
  3. Machine-verifiable ELF provenance proof (zero unanchored matches):
     - `direct_slice_table`: PC32 relocation resolves to a `.rela.dyn -> .data.rel.ro -> .rodata` `&[&str]` slice table (len >= 2).
     - `direct_expected_vtable`: PC32 relocation resolves to a `.rela.dyn -> .data.rel.ro` `dyn serde_core::de::Expected` vtable whose slot 3 (`+24`) resolves to `Expected::fmt` -> `.rodata` expected string.
     - `callee_slice_table`: PLT32 call relocation resolves to a `.text` FDE containing a verified `.rela.dyn -> .data.rel.ro -> .rodata` `&[&str]` slice table (len >= 2).
     - `callee_vtable`: PLT32 call relocation resolves to a `.text` FDE containing a verified `dyn Expected` vtable -> `Expected::fmt` -> `.rodata` string.
  4. Zero overlap internally, with live Wave-9 `research/byte-windows.json`, and
     across all sibling peer packets.

Usage (repository root):
  Generate:
    PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-002-node115-serde-monomorph-wave3-census/census.py
  Verify committed packet against artifacts/node/115/hl-node:
    PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-002-node115-serde-monomorph-wave3-census/census.py --verify
"""
import bisect
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
TARGET = 'artifacts/node/115/hl-node'
WINDOW_PREFIX = 'node115-serde-mono3-'
HARNESSES = [
    ('harness_main', 'hl_node115_serde_w3_census'),
    ('harness_aliases', 'hl_node115_serde_w3_aliases'),
    ('harness_w2_e0', 'hl_mono_w2_e0'),
]
MIN_BYTES = 32
ALLOWED_TYPES = (
    'ContentDeserializer',
    'EnumDeserializer',
    'EnumRefDeserializer',
    'VariantAccess',
    'UnitVariantAccess',
    'VariantDeserializer',
    'MapDeserializer',
    'MapAccess',
    'SeqAccess',
)

sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402
from byte_progress import compare  # noqa: E402

DEFAULT_DEPS = ROOT / 'work/target/thinlto-surge/x86_64-unknown-linux-gnu/release/deps'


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


def read_ident_str_at(data: bytes, rodata: dict, datarelro: dict, rel_map: dict, va: int):
    dr_va, dr_off, dr_sz = datarelro['address'], datarelro['offset'], datarelro['size']
    ro_va, ro_off, ro_end = rodata['address'], rodata['offset'], rodata['address'] + rodata['size']
    if not (dr_va <= va <= dr_va + dr_sz - 16):
        return None
    ptr = rel_map.get(va)
    if ptr is None:
        return None
    ln = struct.unpack_from('<Q', data, dr_off + (va - dr_va) + 8)[0]
    if ln == 0 or ln > 96 or not (ro_va <= ptr <= ro_end - ln):
        return None
    raw = data[ro_off + (ptr - ro_va):ro_off + (ptr - ro_va) + ln]
    if all((48 <= c <= 57) or (65 <= c <= 90) or (97 <= c <= 122) or c in (45, 95) for c in raw):
        return raw.decode('ascii')
    return None


def verify_slice_table_pair(data: bytes, rodata: dict, datarelro: dict, rel_map: dict, tva: int):
    s0 = read_ident_str_at(data, rodata, datarelro, rel_map, tva)
    s1 = read_ident_str_at(data, rodata, datarelro, rel_map, tva + 16)
    if s0 is not None and s1 is not None:
        return [s0, s1]
    return None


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


def inspect_callee_proof(data: bytes, text: dict, rodata: dict, datarelro: dict, rel_map: dict, fde_by_start: dict, cva: int):
    if cva not in fde_by_start:
        return None
    t_va, t_off = text['address'], text['offset']
    ce = fde_by_start[cva]
    cn = ce - cva
    cb = data[t_off + cva - t_va:t_off + ce - t_va]
    pos = 0
    while True:
        idx = cb.find(b'\x8d', pos)
        if idx == -1 or idx + 6 > cn:
            break
        pos = idx + 1
        if idx > 0 and cb[idx - 1] in (0x48, 0x4c) and (cb[idx + 1] & 0xc7) == 0x05:
            tva = cva + idx + 6 + struct.unpack_from('<i', cb, idx + 2)[0]
            pair = verify_slice_table_pair(data, rodata, datarelro, rel_map, tva)
            if pair is not None:
                return {'kind': 'callee_slice_table', 'callee_va': cva, 'table_va': tva, 'strings_prefix': pair}
            vp = resolve_expected_vtable(data, text, rodata, datarelro, rel_map, fde_by_start, tva)
            if vp is not None:
                return {'kind': 'callee_vtable', 'callee_va': cva, **vp}
    return None


def find_elf_proof(data: bytes, text: dict, rodata: dict, datarelro: dict, rel_map: dict, fde_by_start: dict, va: int, tgt: bytes, rel):
    n = len(tgt)
    for item in rel:
        o, rt, add = (item['offset'], item['kind'], item['addend']) if isinstance(item, dict) else item
        if rt != 2 or o + 4 > n:
            continue
        tva = va + o - add + struct.unpack_from('<i', tgt, o)[0]
        pair = verify_slice_table_pair(data, rodata, datarelro, rel_map, tva)
        if pair is not None:
            return {'kind': 'direct_slice_table', 'table_va': tva, 'strings_prefix': pair}
        vp = resolve_expected_vtable(data, text, rodata, datarelro, rel_map, fde_by_start, tva)
        if vp is not None:
            return {'kind': 'direct_expected_vtable', **vp}
    for item in rel:
        o, rt, add = (item['offset'], item['kind'], item['addend']) if isinstance(item, dict) else item
        if rt != 4 or o + 4 > n:
            continue
        cva = va + o - add + struct.unpack_from('<i', tgt, o)[0]
        cp = inspect_callee_proof(data, text, rodata, datarelro, rel_map, fde_by_start, cva)
        if cp is not None:
            return cp
    return None


def verify_proof(data: bytes, text: dict, rodata: dict, datarelro: dict, rel_map: dict, fde_by_start: dict, va: int, tgt: bytes, rel, proof: dict) -> bool:
    n = len(tgt)
    kind = proof.get('kind')
    pc32_targets = set()
    call_targets = set()
    for item in rel:
        o, rt, add = item['offset'], item['kind'], item['addend']
        if o + 4 > n:
            continue
        tva = va + o - add + struct.unpack_from('<i', tgt, o)[0]
        if rt == 2:
            pc32_targets.add(tva)
        elif rt == 4:
            call_targets.add(tva)
    if kind == 'direct_slice_table':
        tva = proof.get('table_va')
        return tva in pc32_targets and verify_slice_table_pair(data, rodata, datarelro, rel_map, tva) == proof.get('strings_prefix')
    if kind == 'direct_expected_vtable':
        vva = proof.get('vtable_va')
        if vva not in pc32_targets:
            return False
        vp = resolve_expected_vtable(data, text, rodata, datarelro, rel_map, fde_by_start, vva)
        return vp is not None and vp['fmt_va'] == proof.get('fmt_va') and vp['expected'] == proof.get('expected')
    if kind in ('callee_slice_table', 'callee_vtable'):
        cva = proof.get('callee_va')
        if cva not in call_targets or cva not in fde_by_start:
            return False
        t_va, t_off = text['address'], text['offset']
        ce = fde_by_start[cva]
        cb = data[t_off + cva - t_va:t_off + ce - t_va]
        callee_leas = set()
        pos = 0
        while True:
            idx = cb.find(b'\x8d', pos)
            if idx == -1 or idx + 6 > len(cb):
                break
            pos = idx + 1
            if idx > 0 and cb[idx - 1] in (0x48, 0x4c) and (cb[idx + 1] & 0xc7) == 0x05:
                callee_leas.add(cva + idx + 6 + struct.unpack_from('<i', cb, idx + 2)[0])
        if kind == 'callee_slice_table':
            tva = proof.get('table_va')
            return tva in callee_leas and verify_slice_table_pair(data, rodata, datarelro, rel_map, tva) == proof.get('strings_prefix')
        vva = proof.get('vtable_va')
        if vva not in callee_leas:
            return False
        vp = resolve_expected_vtable(data, text, rodata, datarelro, rel_map, fde_by_start, vva)
        return vp is not None and vp['fmt_va'] == proof.get('fmt_va') and vp['expected'] == proof.get('expected')
    return False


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
    intervals = []
    for pat in ('*/records.json', '*/census.json'):
        for rec_file in sorted((ROOT / 'research/work-items').glob(pat)):
            if rec_file.parent.resolve() == HERE.resolve():
                continue
            try:
                d = json.loads(rec_file.read_text(encoding="utf-8"))
            except Exception:
                continue
            rows = d if isinstance(d, list) else d.get('windows', d.get('records', []))
            if not isinstance(rows, list):
                continue
            for r in rows:
                if not isinstance(r, dict):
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


def classify_allowed_symbol(sym: str):
    if 'drop_in_place' in sym or 'hl_node115_' in sym or 'hl_mono_w2_' in sym:
        return None
    if not any(t in sym for t in ALLOWED_TYPES):
        return None
    if 'serde_json..de..' in sym:
        return ('vendored-crates', 'serde_json')
    if 'serde..private..de..content..' in sym or '5serde7private2de7content' in sym:
        return ('vendored-crates', 'serde')
    return None


def generate(deps: Path = DEFAULT_DEPS):
    data = (ROOT / TARGET).read_bytes()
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
    for f in fdes:
        if f['section'] == '.text' and starts_cnt[f['start']] == 1:
            n = f['end'] - f['start']
            if n < MIN_BYTES or _overlaps(merged, m_starts, f['start'], f['end']):
                continue
            off = text['offset'] + f['start'] - text['address']
            by_len.setdefault(n, []).append((f['start'], data[off:off + n]))

    lockfiles = []
    for hdir, _ in HARNESSES:
        lp = HERE / hdir / 'Cargo.lock'
        lockfiles.append({'path': str(lp.relative_to(ROOT)), 'sha256': sha(lp.read_bytes())})
    s_ver, s_src, s_chk = lock_package_entry(HERE / HARNESSES[0][0] / 'Cargo.lock', 'serde')
    sj_ver, sj_src, sj_chk = lock_package_entry(HERE / HARNESSES[0][0] / 'Cargo.lock', 'serde_json')
    ver_map = {'serde': s_ver, 'serde_json': sj_ver}

    claimed = {}
    records = []
    for hdir, bin_name in HARNESSES:
        cgus = [p for p in sorted(deps.glob(f'{bin_name}-*.rcgu.o')) if not p.name.endswith('.rcgu.o.rcgu.o')]
        for obj_path in cgus:
            obj = obj_path.read_bytes()
            if obj[:4] != b'\x7fELF':
                continue
            for symbols, body, rel in object_functions_xindex(obj):
                sym = symbols[0]
                cls = classify_allowed_symbol(sym)
                if cls is None:
                    continue
                dep_id, crate_name = cls
                n = len(body)
                if n < MIN_BYTES or n not in by_len:
                    continue
                rel_mask = bytearray(n)
                for o, _, _ in rel:
                    for k in range(o, min(n, o + 4)):
                        rel_mask[k] = 1
                if sum(rel_mask) * 2 > n:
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
                body_sha = sha(body)
                rel_rows = [{'offset': o, 'kind': t, 'width': 4, 'addend': a} for o, t, a in rel]
                for va, target in by_len[n]:
                    if va in claimed or target[bs:bs + bl] != needle:
                        continue
                    if any(rel_mask[i] == 0 and target[i] != body[i] for i in range(n)):
                        continue
                    proof = find_elf_proof(data, text, rodata, datarelro, rel_map, fde_by_start, va, target, rel)
                    if proof is None:
                        continue
                    cmp = compare(body, target, rel_rows)
                    if not cmp['relocation_qualified'] or cmp.get('relaxations'):
                        continue
                    rec = {
                        'symbol': sym,
                        'cgu': obj_path.name,
                        'bin_name': bin_name,
                        'harness': hdir,
                        'dependency': dep_id,
                        'crate': crate_name,
                        'candidate_versions': [ver_map[crate_name]],
                        'proof': proof,
                        'start': va,
                        'end': va + n,
                        'bytes': n,
                        'target_body_sha256': sha(target),
                        'source_body': body,
                        'source_body_sha256': body_sha,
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
    for r in records:
        body = r.pop('source_body')
        r['source_offset'] = len(blob)
        blob += body
    (HERE / 'bodies.bin').write_bytes(blob)

    by_crate, by_proof = {}, {}
    for r in records:
        ck = f"{r['dependency']}:{r['crate']}"
        ce = by_crate.setdefault(ck, {'windows': 0, 'bytes': 0, 'raw_equal_windows': 0})
        ce['windows'] += 1
        ce['bytes'] += r['bytes']
        ce['raw_equal_windows'] += int(r['raw_equal'])
        pk = r['proof']['kind']
        pe = by_proof.setdefault(pk, {'windows': 0, 'bytes': 0})
        pe['windows'] += 1
        pe['bytes'] += r['bytes']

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
            f'serde {s_ver}': {'source': s_src, 'checksum': s_chk},
            f'serde_json {sj_ver}': {'source': sj_src, 'checksum': sj_chk},
        },
        'bodies': {'path': 'bodies.bin', 'bytes': len(blob), 'sha256': sha(blob)},
        'summary': {
            'total_windows': len(records),
            'total_bytes': sum(r['bytes'] for r in records),
            'raw_equal_windows': sum(int(r['raw_equal']) for r in records),
            'relaxed_windows': 0,
            'by_proof': by_proof,
            'by_dependency': {
                'vendored-crates': {
                    'windows': len(records),
                    'bytes': sum(r['bytes'] for r in records),
                    'raw_equal_windows': sum(int(r['raw_equal']) for r in records),
                }
            },
            'by_crate': by_crate,
        },
        'records': records,
    }
    (HERE / 'census.json').write_text(json.dumps(out, indent=1) + '\n', encoding="utf-8")
    print(json.dumps(out['summary'], indent=1))


def verify():
    census = json.loads((HERE / 'census.json').read_text(encoding="utf-8"))
    bodies = (HERE / 'bodies.bin').read_bytes()
    data = (ROOT / TARGET).read_bytes()
    if sha(data) != census['target']['sha256']:
        raise AssertionError('target node115 SHA-256 mismatch')
    if sha(bodies) != census['bodies']['sha256'] or len(bodies) != census['bodies']['bytes']:
        raise AssertionError('bodies.bin digest/size mismatch')

    licenses = json.loads((HERE / 'licenses.json').read_text(encoding="utf-8"))
    missing_lic = set(census['lock_packages']) - set(licenses)
    if missing_lic:
        raise AssertionError(f'missing license entries: {sorted(missing_lic)}')

    text, rodata, datarelro, rel_map, fdes, fde_by_start = load_node115_elf(data)
    fde_map = {(f['start'], f['end']) for f in fdes if f['section'] == '.text'}

    seen = []
    total_bytes = 0
    for rec in census['records']:
        start, end = rec['start'], rec['end']
        n = end - start
        if n < MIN_BYTES or n != rec['bytes'] or (start, end) not in fde_map:
            raise AssertionError(f'invalid FDE at 0x{start:x}')
        cls = classify_allowed_symbol(rec['symbol'])
        if cls != (rec['dependency'], rec['crate']):
            raise AssertionError(f"disallowed/mismatched symbol {rec['symbol']}")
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
        if not verify_proof(data, text, rodata, datarelro, rel_map, fde_by_start, start, tgt, rec['relocations'], rec['proof']):
            raise AssertionError(f'ELF provenance proof failed at 0x{start:x}')
        seen.append((start, end))
        total_bytes += n

    seen.sort()
    for a, b in zip(seen, seen[1:]):
        if b[0] < a[1]:
            raise AssertionError(f'internal overlap at 0x{b[0]:x} < 0x{a[1]:x}')
    if total_bytes != census['summary']['total_bytes'] or len(seen) != census['summary']['total_windows']:
        raise AssertionError('summary totals mismatch')
    print(
        f"VERIFIED RE-002-node115-serde-monomorph-wave3-census: {len(seen)} windows, "
        f"{total_bytes:,} bytes, 0 relaxed"
    )


def main():
    if '--verify' in sys.argv[1:]:
        verify()
    else:
        generate()


if __name__ == '__main__':
    main()
