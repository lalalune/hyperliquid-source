#!/usr/bin/env python3
"""RE-001 Wave-20 "unattributed-a" census for node #115 (hl-node a6e2897c...).

Bucket: uncovered complete .eh_frame .text FDEs with no panic-Location reference
(work/wave20/unattributed-a.json, generated from research/byte-windows.json @ a9158912b).

Method: rebuild locked, offline rustc 1.95.0 ThinLTO + tikv-jemallocator harnesses
(identical copies of precedent packet harnesses, see README), extract every complete
function section of every post-codegen object, prefilter by a disassembly-masked
fingerprint, then admit a bucket FDE only when tools/byte_progress.py::compare
relocation-qualifies the compiled body and one of three admission tiers holds
against ALL node #115 .text FDEs of equal length:

  unique_fde               len>=32,  unmasked>=16, rel*2<=len, hits==1
  high_entropy_multi_copy  len>=128, unmasked>=96, rel*2<=len, 2<=hits<=4
  callee_identical_copies  len>=128, unmasked>=96, rel*2<=len, hits>=5, >=2 relocation
                           fields, and every hit resolves every relocation field to the
                           SAME absolute target (S = P + disp - A), i.e. the hits are
                           duplicate copies of one function with identical callees/data.
  callee_identical_copies_small  64<=len<128, unmasked>=48, rel*2<=len, hits>=2, >=2
                           relocation fields, identical resolved targets across all hits
                           (new in this packet; reported separately).

Every template that relocation-qualifies on the FDE must classify to the same single
dependency (rust-core / rust-alloc / rust-std / vendored-crates:<crate>); drop_in_place
glue is classified rust-core (core::ptr::drop_in_place shim) as in the Wave-2 ThinLTO
precedent.  No first-party credit.  PIE .data.rel.ro panic-Location gate: reject when any
PC32 field resolves to a first-party /home/ubuntu/hl/ Location.

Usage (repository root):
  python3 research/work-items/RE-001-node115-wave20-unattributed-a-census/census.py --generate
  python3 research/work-items/RE-001-node115-wave20-unattributed-a-census/census.py --verify
"""
import argparse
import bisect
import hashlib
import json
import os
import re
import struct
import sys
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent


def find_root(start):
    for p in (start, *start.parents):
        if (p / 'artifacts/node/115/hl-node').is_file() and (p / 'tools/byte_progress.py').is_file():
            return p
    raise SystemExit('repository root not found')


ROOT = find_root(HERE)
# Overlap baseline is the pre-Wave-20 registry: windows from sibling Wave-20
# packets (including this one) are excluded here, and cross-packet duplicates
# are resolved and verified by RE-001-node115-wave20-consolidation.
WAVE20_PREFIX = 'node115-w20-'
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

TARGET = 'artifacts/node/115/hl-node'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PREFIX = 'node115-w20-unattributed-a-'
REL = HERE.relative_to(ROOT).as_posix()
BUCKET = 'work/wave20/unattributed-a.json'
TARGET_DIR = 'work/target/w20-unattributed-a'
OK_RELOC = (2, 4, 9, 41, 42)
TIERS = ('unique_fde', 'high_entropy_multi_copy', 'callee_identical_copies', 'callee_identical_copies_small')
SYSROOT = {'core': 'rust-core', 'alloc': 'rust-alloc', 'std': 'rust-std'}
SYSROOT_INTERNAL = {'rustc_demangle', 'gimli', 'addr2line', 'object', 'panic_unwind',
                    'panic_abort', 'std_detect', 'unwind', 'profiler_builtins', 'compiler_builtins'}
# harness name -> precedent packet directory it was copied from byte-for-byte
HARNESSES = {
    'hl_w17_conc': 'research/work-items/RE-002-node115-concrete-crates-wave17-census/harness',
    'rt_cli_regex_par_crypto': 'research/work-items/RE-002-node115-rust-tls-runtime-census/rt_cli_regex_par_crypto',
    'thinlto_sv1': 'research/work-items/RE-002-node115-thinlto-std-vendor-census/sv1',
    'thinlto_sv2': 'research/work-items/RE-002-node115-thinlto-std-vendor-census/sv2',
    'thinlto_w2b': 'research/work-items/RE-002-node115-thinlto-wave2-census/w2b',
    'thinlto_w3cs': 'research/work-items/RE-002-node115-thinlto-wave3-census/w3cs',
    'thinlto_w3_matrix': 'research/work-items/RE-002-node115-thinlto-wave3-census/w3_matrix',
    'thinlto_w3_revm41': 'research/work-items/RE-002-node115-thinlto-wave3-census/w3_revm41',
    'w5_alloc_collections': 'research/work-items/RE-002-node115-rust-vendor-wave5-census/w5_alloc_collections',
    'w6_h2_hyper_tokio_exact': 'research/work-items/RE-002-node115-rust-vendor-wave6-census/w6_h2_hyper_tokio_exact',
    'w6_log4rs_chrono_hyper16': 'research/work-items/RE-002-node115-rust-vendor-wave6-census/w6_log4rs_chrono_hyper16',
    'w6_tokio_153': 'research/work-items/RE-002-node115-rust-vendor-wave6-census/w6_tokio_153',
    'w7e_btree_sort_grid2': 'research/work-items/RE-002-node115-rust-vendor-wave7-census/w7e_btree_sort_grid2',
    'w7_evm_alloy_revm_crypto': 'research/work-items/RE-002-node115-rust-vendor-wave7-census/w7_evm_alloy_revm_crypto',
    'w7_stdlib_sort_btree_deque': 'research/work-items/RE-002-node115-rust-vendor-wave7-census/w7_stdlib_sort_btree_deque',
    'w7_tokio_tower_openssl_net': 'research/work-items/RE-002-node115-rust-vendor-wave7-census/w7_tokio_tower_openssl_net',
    'zforks_w4_math_serde_rpc': 'research/work-items/RE-002-node115-zforks-wave4-byte-matches/w4_math_serde_rpc',
    'ser_w14': 'research/work-items/RE-002-node115-ser-encode-wave14-census/harness',
    'w6_http_h2_hyper_axum_deep': 'research/work-items/RE-002-node115-rust-vendor-wave6-census/w6_http_h2_hyper_axum_deep',
    'w8c_btree_layout_drop_and_deque': 'research/work-items/RE-002-node115-rust-vendor-wave8-census/w8c_btree_layout_drop_and_deque',
    'w5_http_h2_tokio_rpc': 'research/work-items/RE-002-node115-rust-vendor-wave5-census/w5_http_h2_tokio_rpc',
    'w6_rayon_hashbrown_indexmap_alloc': 'research/work-items/RE-002-node115-rust-vendor-wave6-census/w6_rayon_hashbrown_indexmap_alloc',
    'w6_tokio_1531_deep': 'research/work-items/RE-002-node115-rust-vendor-wave6-census/w6_tokio_1531_deep',
    'rmp_opaq': 'research/work-items/RE-002-node115-rmp-serde-opaque-containers-census/harness',
    # independently authored in this packet
    'w20a_sweep1': 'authored',
    'w20a_drop1': 'authored',
}
EXTRA_HARNESSES_FILE = HERE / 'harness' / 'extra_harnesses.json'


def harness_map():
    m = dict(HARNESSES)
    if EXTRA_HARNESSES_FILE.is_file():
        m.update(json.loads(EXTRA_HARNESSES_FILE.read_text(encoding="utf-8")))
    return m


def sha(b):
    return hashlib.sha256(b).hexdigest()


# ---------------------------------------------------------------- target ELF
def load_target():
    data = (ROOT / TARGET).read_bytes()
    if sha(data) != TARGET_SHA256:
        raise SystemExit('target SHA-256 mismatch')
    secs = sections(data)
    sec = {s['name']: s for s in secs}
    text, ro, dr, rd = sec['.text'], sec['.rodata'], sec['.data.rel.ro'], sec['.rela.dyn']
    rel_map = {}
    for pos in range(rd['offset'], rd['offset'] + rd['size'], 24):
        r_off, r_info, r_add = struct.unpack_from('<QQq', data, pos)
        if (r_info & 0xffffffff) == 8:
            rel_map[r_off] = r_add
    ro_va, ro_off, ro_end = ro['address'], ro['offset'], ro['address'] + ro['size']
    dr_va, dr_off, dr_end = dr['address'], dr['offset'], dr['address'] + dr['size']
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
    bylen = defaultdict(list)
    for s, e in fde_by_start.items():
        bylen[e - s].append(s)
    return data, text, loc_by_va, fde_by_start, bylen


def tslice(data, text, s, n):
    o = text['offset'] + (s - text['address'])
    return data[o:o + n]


def location_gate(data, text, loc_by_va, start, rels):
    """None if any PC32 field resolves to a first-party Location; else sorted dependency Locations."""
    locs = set()
    base = text['offset'] + (start - text['address'])
    for r in rels:
        if r['kind'] != 2:
            continue
        disp = struct.unpack_from('<i', data, base + r['offset'])[0]
        va = start + r['offset'] + disp - r['addend']
        loc = loc_by_va.get(va)
        if loc is not None:
            if '/home/ubuntu/hl/' in loc and 'z_vendor/' not in loc:
                return None
            locs.add(loc)
    return sorted(locs)


def resolved_targets(data, text, start, rels):
    base = text['offset'] + (start - text['address'])
    return tuple(start + r['offset'] + struct.unpack_from('<i', data, base + r['offset'])[0] - r['addend'] for r in rels)


def all_hits(data, text, bylen, body, rels):
    """Every node #115 .text FDE of equal length that relocation-qualifies against body."""
    n = len(body)
    masked = {i for r in rels for i in range(r['offset'], r['offset'] + 4)}
    um = [i for i in range(n) if i not in masked]
    probe = [(i, body[i]) for i in um[::max(1, len(um) // 24)]]
    out = []
    for s in sorted(bylen.get(n, ())):
        t = tslice(data, text, s, n)
        if any(t[i] != b for i, b in probe):
            continue
        r = compare(body, t, rels)
        if r['relocation_qualified']:
            out.append(s)
    return out


def tier_of(data, text, body, rels, hits):
    n = len(body)
    relb = 4 * len(rels)
    um = n - relb
    if relb * 2 > n:
        return None
    h = len(hits)
    if h == 1 and n >= 32 and um >= 16:
        return 'unique_fde'
    if 2 <= h <= 4 and n >= 128 and um >= 96:
        return 'high_entropy_multi_copy'
    if h >= 2 and len(rels) >= 2 and (h >= 5 and n >= 128 and um >= 96 or 64 <= n < 128 and um >= 48):
        if len({resolved_targets(data, text, s, rels) for s in hits}) == 1:
            return 'callee_identical_copies' if n >= 128 else 'callee_identical_copies_small'
    return None


# ---------------------------------------------------------------- symbols
def lock_versions(lock):
    out = {}
    for block in Path(lock).read_text(encoding="utf-8").split('[[package]]')[1:]:
        name = re.search(r'^name = "([^"]+)"', block, re.M).group(1)
        ver = re.search(r'^version = "([^"]+)"', block, re.M).group(1)
        src = re.search(r'^source = "([^"]+)"', block, re.M)
        if src and src.group(1).startswith('registry+'):
            out.setdefault(name.replace('-', '_'), []).append((name, ver))
    return out


def defining_ident(sym):
    """Defining crate ident of a legacy (_ZN) or v0 (_R) Rust symbol path."""
    if sym.startswith('_ZN'):
        m = re.match(r'^_ZN(\d+)', sym)
        ln = int(m.group(1))
        seg = sym[3 + len(m.group(1)):3 + len(m.group(1)) + ln]
        if seg.startswith(('_$LT$', '$LT$')):
            inner = seg[5:] if seg.startswith('_$LT$') else seg[4:]
            changed = True
            while changed:
                changed = False
                for pfx in ('$RF$', '$u5b$', 'mut$u20$', '$BP$const$u20$', '$BP$mut$u20$', 'dyn$u20$'):
                    if inner.startswith(pfx):
                        inner = inner[len(pfx):]
                        changed = True
            if inner.startswith('impl$u20$'):
                inner = inner[9:]
            m2 = re.match(r'^([a-zA-Z_][a-zA-Z0-9_]*)\.\.', inner)
            if m2:
                return m2.group(1)
            pos = inner.find('$u20$as$u20$')
            if pos >= 0:
                m3 = re.match(r'^([a-zA-Z_][a-zA-Z0-9_]*)\.\.', inner[pos + 12:])
                if m3:
                    return m3.group(1)
            return None
        return seg if re.match(r'^[a-zA-Z][a-zA-Z0-9_]*$', seg) else None
    if sym.startswith('_R'):
        m = re.search(r'C(?:s[0-9a-zA-Z]*_)?(\d+)([a-zA-Z_][a-zA-Z0-9_]*)', sym)
        if m and len(m.group(2)) >= int(m.group(1)):
            return m.group(2)[:int(m.group(1))]
    return None


def classify(sym, versions):
    """(dependency, crate, [versions]) or None (harness crate / unknown / sysroot-internal)."""
    if 'drop_in_place' in sym:
        return ('rust-core', 'core', ('rustc-1.95.0-sysroot',))
    ident = defining_ident(sym)
    if not ident or ident.startswith('_') or ident in SYSROOT_INTERNAL:
        return None
    if ident in SYSROOT:
        return (SYSROOT[ident], ident, ('rustc-1.95.0-sysroot',))
    c = versions.get(ident)
    if not c:
        return None
    names = {n for n, _ in c}
    if len(names) != 1:
        return None
    return ('vendored-crates', next(iter(names)), tuple(sorted(v for _, v in c)))


# ---------------------------------------------------------------- objects
def object_functions(obj):
    if obj[:4] != b'\x7fELF':
        return
    e_shoff = struct.unpack_from('<Q', obj, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from('<HHH', obj, 58)
    sh0 = struct.unpack_from('<IIQQQQIIQQ', obj, e_shoff)
    if e_shnum == 0:
        e_shnum = sh0[5]
    shs = [struct.unpack_from('<IIQQQQIIQQ', obj, e_shoff + i * e_shentsize) for i in range(e_shnum)]
    symtab = next((s for s in shs if s[1] == 2), None)
    if symtab is None:
        return
    strtab = shs[symtab[6]]
    xidx = None
    for s in shs:
        if s[1] == 18:
            xidx = struct.unpack_from(f'<{s[5] // 4}I', obj, s[4])
    rela = {s[7]: s for s in shs if s[1] == 4}
    names = defaultdict(list)
    for i in range(symtab[5] // 24):
        st_name, st_info, _, st_shndx, st_value, st_size = struct.unpack_from('<IBBHQQ', obj, symtab[4] + i * 24)
        if st_size == 0 or (st_info & 0xf) != 2:
            continue
        si = xidx[i] if st_shndx == 0xffff and xidx is not None else st_shndx
        if not 0 < si < e_shnum or st_value != 0 or st_size != shs[si][5]:
            continue
        o = strtab[4] + st_name
        names[si].append(obj[o:obj.index(b'\x00', o)].decode('utf-8', 'replace'))
    for si, nm in names.items():
        sh = shs[si]
        if sh[1] != 1 or not (sh[2] & 4):
            continue
        rels = []
        r = rela.get(si)
        if r is not None:
            for pos in range(r[4], r[4] + r[5], 24):
                r_off, r_info, r_add = struct.unpack_from('<QQq', obj, pos)
                rels.append((r_off, r_info & 0xffffffff, r_add))
        yield sorted(nm), obj[sh[4]:sh[4] + sh[5]], sorted(rels)


# ---------------------------------------------------------------- generate
def _dmask(md, x86, body):
    import capstone
    m = set()
    n = len(body)
    for ins in md.disasm(body, 0):
        for op in ins.operands:
            if op.type == x86.X86_OP_MEM and op.mem.base == x86.X86_REG_RIP:
                m.update(range(ins.address + ins.disp_offset, ins.address + ins.disp_offset + 4))
        g = ins.groups
        if (capstone.CS_GRP_CALL in g or capstone.CS_GRP_JUMP in g) and len(ins.operands) == 1 \
                and ins.operands[0].type == x86.X86_OP_IMM and ins.imm_size == 4:
            if capstone.CS_GRP_CALL in g or not 0 <= ins.operands[0].imm < n:
                m.update(range(ins.address + ins.imm_offset, ins.address + ins.imm_offset + 4))
    return m


def _fp(md, x86, body, extra=()):
    m = _dmask(md, x86, body) | set(extra)
    b = bytearray(body)
    for k in m:
        if k < len(b):
            b[k] = 0
    return hashlib.sha1(bytes(b)).hexdigest()


def generate():
    import capstone
    from capstone import x86
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    data, text, loc_by_va, fde_by_start, bylen = load_target()
    bucket = {int(f['start'], 16): int(f['end'], 16)
              for f in json.loads((ROOT / BUCKET).read_text(encoding="utf-8"))['fdes']}
    occupied = registry_intervals()
    # fingerprint bucket FDEs
    fp_idx = defaultdict(list)
    for s, e in bucket.items():
        if fde_by_start.get(s) != e or overlaps(occupied, s, e):
            continue
        fp_idx[(e - s, _fp(md, x86, tslice(data, text, s, e - s)))].append(s)
    sizes = {k[0] for k in fp_idx}
    hmap = harness_map()
    versions = {h: lock_versions(HERE / 'harness' / h / 'Cargo.lock') for h in hmap}
    templates = {}
    for h in sorted(hmap):
        tdir = ROOT / TARGET_DIR / h
        objs = sorted(tdir.glob('**/deps/*.rcgu.o'))
        print(f'{h}: {len(objs)} objects', file=sys.stderr, flush=True)
        for p in objs:
            try:
                obj = p.read_bytes()
                funcs = list(object_functions(obj))
            except Exception as ex:  # pragma: no cover
                print('skip', p, ex, file=sys.stderr)
                continue
            for names, body, rels in funcs:
                if len(body) not in sizes or any(t not in OK_RELOC for _, t, _ in rels):
                    continue
                key = (len(body), _fp(md, x86, body, {i for o, _, _ in rels for i in range(o, o + 4)}))
                if key not in fp_idx:
                    continue
                rd = [{'offset': o, 'width': 4, 'kind': t, 'addend': a} for o, t, a in rels]
                tk = (sha(body), tuple((o, t, a) for o, t, a in rels))
                t = templates.setdefault(tk, {'body': body, 'rels': rd, 'cands': fp_idx[key], 'syms': set()})
                for nm in names:
                    t['syms'].add((h, re.sub(r'\.llvm\.\d+$', '', nm)))
    print(f'{len(templates)} fingerprint templates', file=sys.stderr, flush=True)
    per_fde = defaultdict(list)
    for tk, t in templates.items():
        hits = all_hits(data, text, bylen, t['body'], t['rels'])
        t['hits'] = hits
        hs = set(hits)
        for s in t['cands']:
            if s in hs:
                per_fde[s].append(tk)
    reasons = Counter()
    reason_bytes = Counter()
    rows = []
    rejected = []
    for s in sorted(per_fde):
        e = bucket[s]
        tks = per_fde[s]
        classes = set()
        for tk in tks:
            for h, sym in templates[tk]['syms']:
                c = classify(sym, versions[h])
                classes.add(None if c is None else c[:2])
        cands = []
        for tk in tks:
            t = templates[tk]
            tier = tier_of(data, text, t['body'], t['rels'], t['hits'])
            if tier:
                cands.append((TIERS.index(tier),
                              len(t['hits']), tk, tier))
        best = min(tks, key=lambda tk: (len(templates[tk]['hits']), tk[0]))
        rsym = label_symbol(templates[best]['syms'])[1]
        if not cands:
            reasons['no_tier'] += 1
            reason_bytes['no_tier'] += e - s
            rejected.append([s, e, 'no_tier', len(templates[best]['hits']), rsym[:160]])
            continue
        if None in classes or len(classes) != 1:
            reasons['class_ambiguous_or_harness'] += 1
            reason_bytes['class_ambiguous_or_harness'] += e - s
            rejected.append([s, e, 'class_ambiguous_or_harness', len(templates[best]['hits']), rsym[:160]])
            continue
        cands.sort(key=lambda c: (c[0], c[1], c[2][0]))
        _, _, tk, tier = cands[0]
        t = templates[tk]
        locs = location_gate(data, text, loc_by_va, s, t['rels'])
        if locs is None:
            reasons['first_party_location'] += 1
            reason_bytes['first_party_location'] += e - s
            rejected.append([s, e, 'first_party_location', len(t['hits']), label_symbol(t['syms'])[1][:160]])
            continue
        rows.append((s, e, tk, tier))
    print('rejections', dict(reasons), dict(reason_bytes), file=sys.stderr)
    (HERE / 'rejections.json').write_text(json.dumps(
        {'note': 'bucket FDEs structurally matched (relocation-qualified) by a compiled template but NOT admitted; '
                 '[start, end, reason, template_hits_in_all_text_fdes, template_symbol]',
         'rows': rejected}, separators=(',', ':')) + '\n', encoding="utf-8")
    emit(data, text, loc_by_va, templates, rows, versions, reasons, reason_bytes, len(per_fde),
         sum(bucket[s] - s for s in per_fde))


def label_symbol(syms):
    return sorted(syms, key=lambda x: (x[1].startswith('_R'), len(x[1]), x))[0]


def emit(data, text, loc_by_va, templates, rows, versions, reasons, reason_bytes, cand_fdes, cand_bytes):
    bodies = bytearray()
    boff = {}
    windows, records = [], []
    template_syms = {}
    lic_needed = {}
    for s, e, tk, tier in rows:
        t = templates[tk]
        body = t['body']
        bs = sha(body)
        if bs not in boff:
            boff[bs] = len(bodies)
            bodies.extend(body)
        h, sym = label_symbol(t['syms'])
        dep, crate, vers = classify(sym, versions[h])
        tgt = tslice(data, text, s, e - s)
        res = compare(body, tgt, t['rels'])
        assert res['relocation_qualified']
        if dep == 'vendored-crates':
            for v in vers:
                lic_needed[f'{crate} {v}'] = None
        template_syms[bs] = sorted({f'{a}:{b}' for a, b in t['syms']})
        i = len(records)
        records.append({
            'id': f'{PREFIX}{s:x}',
            'start': s, 'end': e, 'bytes': e - s,
            'source_offset': boff[bs], 'source_body_sha256': bs,
            'tier': tier, 'hits': t['hits'],
            'raw_equal_bytes': res['raw_equal_bytes'],
            'dependency': dep, 'crate': crate, 'crate_versions': list(vers),
            'harness': h, 'source_symbol': sym,
            'locations': location_gate(data, text, loc_by_va, s, t['rels']),
            'relocations': t['rels'],
        })
        vtxt = '/'.join(vers)
        windows.append({
            'id': f'{PREFIX}{s:x}',
            'label': f'{crate} ({vtxt}) {sym[:120]}',
            'component': 'foundation',
            'dependency': dep,
            'target': 'node115',
            'start': s,
            'end': e,
            'target_body_sha256': sha(tgt),
            'source': {'path': f'{REL}/bodies.bin', 'encoding': 'binary', 'offset': boff[bs], 'body_sha256': bs},
            'source_kind': 'sysroot-crate rebuild' if dep.startswith('rust-') else 'published-crate rebuild',
            'boundary_basis': ('Complete .eh_frame .text FDE matched to rustc 1.95.0 ThinLTO + tikv-jemallocator '
                               f'Wave-20 unattributed-a rebuild ({tier}) with PIE .data.rel.ro Location gate'),
            'evidence': f'{REL}/windows.json',
            'relocations': {'path': f'{REL}/windows.json', 'pointer': ['records', i, 'relocations']},
        })
    lic = {}
    for k in sorted(lic_needed):
        name, ver = k.rsplit(' ', 1)
        lic[k] = crate_license(name, ver)
    (HERE / 'licenses.json').write_text(json.dumps(lic, indent=1, sort_keys=True) + '\n', encoding="utf-8")
    (HERE / 'bodies.bin').write_bytes(bytes(bodies))
    doc = {
        'schema_version': 1,
        'work_item': HERE.name,
        'target': TARGET,
        'target_sha256': TARGET_SHA256,
        'toolchain': 'rustc 1.95.0 (59807616e 2026-04-14), x86_64-unknown-linux-gnu',
        'profile': 'opt-level=3, overflow-checks=true, lto="thin", tikv-jemallocator=0.6.0, -C save-temps',
        'bucket': BUCKET,
        'window_prefix': PREFIX,
        'bodies_sha256': sha(bytes(bodies)),
        'bodies_size': len(bodies),
        'summary': summarize(records, reasons, reason_bytes, cand_fdes, cand_bytes),
        'windows': windows,
        'records': records,
        'templates': {k: template_syms[k] for k in sorted(template_syms)},
    }
    (HERE / 'windows.json').write_text(json.dumps(doc, separators=(',', ':')) + '\n', encoding="utf-8")
    print(json.dumps(doc['summary'], indent=1))


def summarize(records, reasons=None, reason_bytes=None, cand_fdes=None, cand_bytes=None):
    by = defaultdict(lambda: [0, 0, 0])
    for r in records:
        for k in (f"dependency:{r['dependency']}", f"crate:{r['dependency']}:{r['crate']}", f"tier:{r['tier']}",
                  f"harness:{r['harness']}", 'family:' + family(r['source_symbol'])):
            by[k][0] += 1
            by[k][1] += r['bytes']
            by[k][2] += r['raw_equal_bytes']
    out = {
        'windows': len(records),
        'bytes': sum(r['bytes'] for r in records),
        'raw_equal_bytes': sum(r['raw_equal_bytes'] for r in records),
        'raw_equal_windows': sum(r['raw_equal_bytes'] == r['bytes'] for r in records),
        'breakdown': {k: {'windows': v[0], 'bytes': v[1], 'raw_equal_bytes': v[2]} for k, v in sorted(by.items())},
    }
    if reasons is not None:
        out['candidate_bucket_fdes'] = cand_fdes
        out['candidate_bucket_bytes'] = cand_bytes
        out['rejections'] = {k: {'fdes': reasons[k], 'bytes': reason_bytes[k]} for k in sorted(reasons)}
    return out


def family(sym):
    if 'drop_in_place' in sym:
        return 'drop_in_place glue'
    if 'call_once' in sym or 'closure' in sym or 'vtable.shim' in sym:
        return 'closure / FnOnce shim'
    if re.search(r'fmt..Debug|fmt..Display|Debug\$GT\$3fmt|Display\$GT\$3fmt|fmt\.\.Write', sym):
        return 'fmt (Debug/Display/Write)'
    if 'Clone' in sym or 'clone' in sym:
        return 'Clone'
    if 'Drop$GT$4drop' in sym or 'ops..drop..Drop' in sym:
        return 'Drop impl'
    if 'sort' in sym:
        return 'slice sort'
    if 'btree' in sym or 'vec_deque' in sym or 'hashbrown' in sym or 'raw_vec' in sym or 'vec..' in sym:
        return 'collections'
    if 'serde' in sym or 'rmp' in sym:
        return 'serde'
    return 'other'


def crate_license(name, ver):
    home = Path(os.environ.get('CARGO_HOME', Path.home() / '.cargo')) / 'registry' / 'src'
    if home.is_dir():
        for reg in sorted(home.iterdir()):
            p = reg / f'{name}-{ver}' / 'Cargo.toml'
            if p.is_file():
                m = re.search(r'^license\s*=\s*"([^"]+)"', p.read_text(errors='replace', encoding="utf-8"), re.M)
                if m:
                    return m.group(1)
    for lp in sorted((ROOT / 'research/work-items').glob('*/licenses.json')):
        if lp.parent == HERE:
            continue
        try:
            d = json.loads(lp.read_text(encoding="utf-8"))
        except Exception:
            continue
        v = d.get(f'{name} {ver}') if isinstance(d, dict) else None
        if isinstance(v, str):
            return v
        if isinstance(v, dict) and isinstance(v.get('license'), str):
            return v['license']
    return 'UNKNOWN'


# ---------------------------------------------------------------- occupancy
def registry_intervals():
    ws = json.loads((ROOT / 'research/byte-windows.json').read_text(encoding="utf-8"))['windows']
    iv = sorted((w['start'], w['end']) for w in ws
                if w.get('target') == 'node115' and not w['id'].startswith(WAVE20_PREFIX))
    return iv


def overlaps(iv, s, e):
    i = bisect.bisect_right(iv, (s, float('inf')))
    if i > 0 and iv[i - 1][1] > s:
        return True
    # scan forward over intervals starting before e
    while i < len(iv) and iv[i][0] < e:
        if iv[i][1] > s:
            return True
        i += 1
    return False


# ---------------------------------------------------------------- verify
PERMISSIVE = ('MIT', 'Apache-2.0', 'BSD-2-Clause', 'BSD-3-Clause', 'ISC', 'Zlib', 'Unicode-3.0',
              'Unicode-DFS-2016', 'CC0-1.0', 'Unlicense', 'BSL-1.0', '0BSD')


WINDOW_KEYS = {'id', 'label', 'component', 'dependency', 'target', 'start', 'end', 'target_body_sha256',
               'source', 'source_kind', 'boundary_basis', 'evidence', 'relocations'}
DEPENDENCIES = ('rust-core', 'rust-alloc', 'rust-std', 'vendored-crates')


def verify(quiet=False, doc=None, bodies=None):
    """Re-derive every window from bodies.bin + the target; SystemExit on any mismatch.

    `doc` / `bodies` override windows.json / bodies.bin (used by the corruption-control tests)."""
    data, text, loc_by_va, fde_by_start, bylen = load_target()
    if doc is None:
        doc = json.loads((HERE / 'windows.json').read_text(encoding="utf-8"))
    if bodies is None:
        bodies = (HERE / 'bodies.bin').read_bytes()
    lic = json.loads((HERE / 'licenses.json').read_text(encoding="utf-8"))
    if sha(bodies) != doc['bodies_sha256'] or len(bodies) != doc['bodies_size']:
        raise SystemExit('bodies.bin digest/size mismatch')
    if doc['target_sha256'] != TARGET_SHA256 or doc.get('window_prefix') != PREFIX:
        raise SystemExit('packet target digest / prefix mismatch')
    versions = {h: lock_versions(HERE / 'harness' / h / 'Cargo.lock') for h in harness_map()}
    occupied = registry_intervals()
    windows, records = doc['windows'], doc['records']
    if len(windows) != len(records):
        raise SystemExit('windows/records length mismatch')
    prev = -1
    ids = set()
    for i, (w, r) in enumerate(zip(windows, records)):
        wid = w['id']
        if not wid.startswith(PREFIX) or wid in ids or wid != r['id'] or wid != f"{PREFIX}{w['start']:x}":
            raise SystemExit(f'bad id {wid}')
        ids.add(wid)
        s, e = w['start'], w['end']
        if type(s) is not int or type(e) is not int or s < prev:
            raise SystemExit(f'unsorted/overlapping {wid}')
        prev = e
        if fde_by_start.get(s) != e or (r['start'], r['end']) != (s, e):
            raise SystemExit(f'{wid} not a complete .eh_frame .text FDE')
        if (r.get('source_offset'), r.get('source_body_sha256')) != (w['source']['offset'], w['source']['body_sha256']):
            raise SystemExit(f'{wid} record does not own its registry source excerpt')
        if overlaps(occupied, s, e):
            raise SystemExit(f'{wid} overlaps research/byte-windows.json')
        if w['relocations'] != {'path': f'{REL}/windows.json', 'pointer': ['records', i, 'relocations']}:
            raise SystemExit(f'{wid} relocation pointer mismatch')
        if set(w) != WINDOW_KEYS or w['evidence'] != f'{REL}/windows.json' or w['dependency'] not in DEPENDENCIES:
            raise SystemExit(f'{wid} registry entry schema mismatch')
        if w['component'] != 'foundation' or w['target'] != 'node115' or w['source']['path'] != f'{REL}/bodies.bin':
            raise SystemExit(f'{wid} bad component/target/source path')
        rels = r['relocations']
        n = e - s
        body = bodies[w['source']['offset']:w['source']['offset'] + n]
        if len(body) != n or sha(body) != w['source']['body_sha256']:
            raise SystemExit(f'{wid} body digest mismatch')
        tgt = tslice(data, text, s, n)
        if sha(tgt) != w['target_body_sha256']:
            raise SystemExit(f'{wid} target digest mismatch')
        res = compare(body, tgt, rels)
        if not res['relocation_qualified'] or res['raw_equal_bytes'] != r['raw_equal_bytes']:
            raise SystemExit(f'{wid} compare failed')
        hits = all_hits(data, text, bylen, body, rels)
        if hits != r['hits'] or s not in hits:
            raise SystemExit(f'{wid} hit census changed')
        tier = tier_of(data, text, body, rels, hits)
        if tier is None or tier != r['tier']:
            raise SystemExit(f'{wid} tier gate failed')
        cls = classify(r['source_symbol'], versions[r['harness']])
        if cls is None or cls[0] != r['dependency'] or cls[0] != w['dependency'] or cls[1] != r['crate']:
            raise SystemExit(f'{wid} attribution mismatch')
        for hs in doc['templates'][w['source']['body_sha256']]:
            hh, sym = hs.split(':', 1)
            c = classify(sym, versions[hh])
            if c is None or c[:2] != cls[:2]:
                raise SystemExit(f'{wid} ambiguous attribution')
        if cls[0] == 'vendored-crates':
            for v in r['crate_versions']:
                expr = lic.get(f"{r['crate']} {v}", '')
                if not any(tok in expr for tok in PERMISSIVE):
                    raise SystemExit(f'{wid} non-permissive or missing license {r["crate"]} {v}')
        if w['source_kind'] != ('sysroot-crate rebuild' if cls[0].startswith('rust-') else 'published-crate rebuild'):
            raise SystemExit(f'{wid} source_kind mismatch')
        locs = location_gate(data, text, loc_by_va, s, rels)
        if locs is None or locs != r['locations']:
            raise SystemExit(f'{wid} Location gate failed')
    summ = summarize(records)
    for k in ('windows', 'bytes', 'raw_equal_bytes', 'raw_equal_windows', 'breakdown'):
        if summ[k] != doc['summary'][k]:
            raise SystemExit(f'summary mismatch {k}')
    if not quiet:
        print(f"PASS: {summ['windows']} windows, {summ['bytes']} B, raw-equal {summ['raw_equal_bytes']} B, "
              f"0 overlaps, all relocation-qualified, tiers and attribution re-derived")
    return summ


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--generate', action='store_true')
    ap.add_argument('--verify', action='store_true')
    a = ap.parse_args()
    if a.generate:
        generate()
    verify()


if __name__ == '__main__':
    main()
