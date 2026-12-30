#!/usr/bin/env python3
"""RE-006 order-book FDE rebuild: independently authored `l1` book functions byte-compared to node #115.

--generate   build stubs.rs + lib_*.rs with rustc 1.95.0 and rewrite windows.json + bodies.bin
--verify     re-derive every window from bodies.bin + the target (default)
--rebuild    with --verify: rebuild the sources into a temp dir and require every committed
             body to be reproduced byte-for-byte
--diff ADDR  build the sources and print a unified diff of the normalized disassembly (Capstone;
             RIP-relative operands and call targets masked) of target FDE ADDR against the built
             body named for it, for near misses recorded under unmatched_attempts
"""
import argparse
import bisect
import hashlib
import json
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent


def find_repo_root(start):
    for p in (start, *start.parents):
        if (p / 'artifacts/node/115/hl-node').is_file() and (p / 'tools/byte_progress.py').is_file():
            return p
    raise SystemExit('Could not locate repository root')


ROOT = find_repo_root(HERE)
REL = HERE.relative_to(ROOT).as_posix()
TARGET = 'artifacts/node/115/hl-node'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PREFIX = 'node115-re006-obfde-'
COMPONENT = 'orderbook'
CANDIDATES = 'candidates.json'
MIN_BYTES = 64
MIN_UNMASKED = 48
TOOLCHAIN = 'rustc 1.95.0 (59807616e 2026-04-14)'
# pool -> (source file, crate name, extra rustc flags)
POOLS = {
    'pie': ('lib_pie.rs', 'ob_pie', ['-C', 'relocation-model=pie']),
    'pic': ('lib_pic.rs', 'ob_pic', []),
}
# Pool "jem": bodies that allocate. node 115 is linked with LTO against jemalloc, so Vec allocation
# inlines to direct malloc/sdallocx GOT calls (no align argument). lib_jem.rs is built as an rlib and
# ThinLTO'd into a throwaway bin whose global allocator is the jemalloc-shaped shim in lib_jem.rs;
# the bin is linked with unresolved externs ignored (never run) and only the post-LTO object of the
# ob_jem crate is read.
JEM = ('lib_jem.rs', 'ob_jem')
JEM_FLAGS = ['-C', 'opt-level=3', '-C', 'overflow-checks=yes', '-C', 'embed-bitcode=yes']
JEM_MAIN = 'fn main() {\n    std::hint::black_box(ob_jem::KEEP);\n}\n'
LIB_FLAGS = ['--crate-type=lib', '-C', 'opt-level=3', '-C', 'overflow-checks=yes',
             '-C', 'codegen-units=256', '-C', 'save-temps']
PROFILE = ('rustc +1.95.0 --edition=2021; stubs.rs: --crate-type=rlib -C opt-level=3; lib_<pool>.rs: '
           + ' '.join(LIB_FLAGS) + ' (one codegen unit per module, crate-local ThinLTO; pool "pie" adds '
           '-C relocation-model=pie); bodies are the post-ThinLTO *.rcgu.o function sections; pool "jem": '
           'lib_jem.rs --crate-type=rlib ' + ' '.join(JEM_FLAGS) + ' -C relocation-model=pie -C codegen-units=1, '
           'then a bin with -C lto=thin -C save-temps --emit=obj,link (jemalloc-shaped global allocator shim, '
           'unresolved externs ignored); bodies are the post-ThinLTO ob_jem object')
SYSROOT_DEPS = {'core': 'rust-core', 'alloc': 'rust-alloc', 'std': 'rust-std'}

sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402


def sha(b):
    return hashlib.sha256(b).hexdigest()


def load_target():
    data = (ROOT / TARGET).read_bytes()
    if sha(data) != TARGET_SHA256:
        raise SystemExit('target SHA-256 mismatch')
    text = next(s for s in sections(data) if s['name'] == '.text')
    _, fdes, _ = fde_extents(data)
    fde_end = {f['start']: f['end'] for f in fdes if f['section'] == '.text'}
    return data, text, fde_end


def tbytes(data, text, s, e):
    off = text['offset'] + s - text['address']
    return data[off:off + (e - s)]


def occupied_intervals():
    """Registry intervals (index list and every shard) excluding this packet's own windows."""
    bw = json.loads((ROOT / 'research/byte-windows.json').read_text(encoding="utf-8"))
    ws = list(bw['windows'])
    for rel in bw.get('shards', []):
        ws += json.loads((ROOT / rel).read_text(encoding="utf-8"))['windows']
    iv = sorted((w['start'], w['end']) for w in ws
                if w.get('target') == 'node115' and not w['id'].startswith(PREFIX))
    merged = []
    for s, e in iv:
        if merged and s < merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], e))
        else:
            merged.append((s, e))
    return merged


def overlaps(merged, s, e):
    i = bisect.bisect_right(merged, (s, float('inf')))
    return (i > 0 and merged[i - 1][1] > s) or (i < len(merged) and merged[i][0] < e)


# Twin FDE -> canonical FDE. A twin reuses the canonical compiled body only when its own target bytes
# compare relocation-qualified against that body and every relocated field decodes to the same
# destination (callees, GOT slots, Locations and other .rodata) in both target FDEs.
TWINS = dict([(0x22eef90, 0x22eea60)])


def twin_check(data, text, twin, canon, body, rels):
    """Return None when twin may reuse the canonical body, else a reason string."""
    tt = tbytes(data, text, twin, twin + len(body))
    tc = tbytes(data, text, canon, canon + len(body))
    if not compare(body, tt, rels)['relocation_qualified']:
        return 'twin target bytes are not relocation-qualified against the canonical body'
    for r in rels:
        o = r['offset']
        dt = twin + o + int.from_bytes(tt[o:o + 4], 'little', signed=True)
        dc = canon + o + int.from_bytes(tc[o:o + 4], 'little', signed=True)
        if dt != dc:
            return 'relocated field at +%#x decodes to %#x in the twin, %#x in the canonical' % (o, dt, dc)
    return None


def twin_verify(data, text, s, named, rec, bodies, w, rels):
    if TWINS.get(s) != named or rec['twin_of'] != '%#x' % named:
        raise ValueError('%s is not a registered twin of its compiled symbol' % w['id'])
    src = w['source']
    why = twin_check(data, text, s, named, bodies[src['offset']:src['offset'] + w['end'] - s], rels)
    if why:
        raise ValueError('%s twin check failed: %s' % (w['id'], why))


# Body order in bodies.bin: the 22 windows of the packet before the scope extension keep their
# bodies (and offsets) first, in address order, so that offsets frozen by other packets (for
# example RE-006-i3915-orderbook-relocations-wave1/previous.json) stay valid; later windows are
# appended in address order.
LEGACY_BODY_ORDER = (
    0x22eea60, 0x22eef90, 0x25da200, 0x25da3e0, 0x2c2de60, 0x2c3f390, 0x2c53550, 0x2c55040,
    0x2c68a80, 0x3c11290, 0x3c11570, 0x3c11b90, 0x3d987f0, 0x46deb90, 0x5593ec0, 0x559cb10,
    0x55c46c0, 0x55c49c0, 0x55c7b00, 0x55c7e10, 0x55e9dd0, 0x55e9f00,
)


def body_order(start):
    if start in LEGACY_BODY_ORDER:
        return (0, LEGACY_BODY_ORDER.index(start))
    return (1, start)


def candidates():
    doc = json.loads((HERE / CANDIDATES).read_text(encoding="utf-8"))
    if doc['target_sha256'] != TARGET_SHA256:
        raise SystemExit('candidate list digest mismatch')
    return {int(x['start'], 16): (int(x['end'], 16), x['attribution'])
            for x in doc['fdes'] + doc.get('extension_fdes', [])}


def object_functions(obj):
    """Yield (symbol, body, relocations) for every non-empty `.text.<symbol>` section."""
    if obj[:4] != b'\x7fELF':
        return
    e_shoff = struct.unpack_from('<Q', obj, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from('<HHH', obj, 58)
    shs = [struct.unpack_from('<IIQQQQIIQQ', obj, e_shoff + i * e_shentsize) for i in range(e_shnum)]
    stro = shs[e_shstrndx][4]
    rela = {s[7]: s for s in shs if s[1] == 4}
    for i, sh in enumerate(shs):
        name = obj[stro + sh[0]:obj.index(b'\0', stro + sh[0])].decode('utf-8', 'replace')
        if not name.startswith('.text.') or sh[5] == 0 or not sh[2] & 4:
            continue
        rels = []
        r = rela.get(i)
        if r:
            for pos in range(r[4], r[4] + r[5], 24):
                o, info, a = struct.unpack_from('<QQq', obj, pos)
                rels.append({'offset': o, 'width': 4, 'kind': info & 0xffffffff, 'addend': a})
        rels.sort(key=lambda x: x['offset'])
        yield name[len('.text.'):], obj[sh[4]:sh[4] + sh[5]], rels


def classify(sym, pool):
    """(accepted, dependency): first-party symbols of the pool crate, or sysroot generics
    instantiated inside it (tagged with their sysroot dependency, never first-party)."""
    crate = JEM[1] if pool == 'jem' else POOLS[pool][1]
    if 'drop_in_place' in sym:
        return False, None
    if sym.startswith(f'_ZN{len(crate)}{crate}'):
        return True, None
    m = re.match(r'^_ZN\d+_\$LT\$([A-Za-z_][A-Za-z0-9_]*)\.\.', sym)
    if m and m.group(1) == crate:
        return True, None
    if m and m.group(1) in SYSROOT_DEPS:
        return True, SYSROOT_DEPS[m.group(1)]
    return False, None


def label(sym):
    s = re.sub(r'17h[0-9a-f]{16}E$', '', sym)
    s = re.sub(r'^_ZN', '', s)
    parts, i = [], 0
    while i < len(s) and s[i].isdigit():
        j = i
        while s[j].isdigit():
            j += 1
        n = int(s[i:j])
        parts.append(s[j:j + n])
        i = j + n
    lab = '::'.join(parts[1:] if parts and parts[0] in {v[1] for v in POOLS.values()} | {JEM[1]} else parts)
    for a, b in (('$LT$', '<'), ('$GT$', '>'), ('$u20$', ' '), ('$u7b$', '{'), ('$u7d$', '}'), ('..', '::')):
        lab = lab.replace(a, b)
    return re.sub(r'(ob_)?(\w+?)_t[0-9a-f]{7}(_[a-z0-9]+)?', r'\2', lab)


def build(outdir):
    """Compile the packet sources; return [(pool, symbol, body, relocations)]."""
    outdir = Path(outdir)
    base = ['rustc', '+1.95.0', '--edition=2021']
    ver = subprocess.run(base[:2] + ['--version'], capture_output=True, text=True, check=True).stdout.strip()
    if ver != TOOLCHAIN:
        raise SystemExit(f'unexpected toolchain: {ver}')

    def run(args):
        r = subprocess.run(args, capture_output=True, text=True, cwd=outdir)
        if r.returncode:
            raise SystemExit(r.stderr[-4000:])

    stubs = outdir / 'libob_stubs.rlib'
    run(base + ['--crate-name', 'ob_stubs', '--crate-type=rlib', '-C', 'opt-level=3',
                str(HERE / 'stubs.rs'), '-o', str(stubs)])
    out = []
    for pool, (src, crate, extra) in POOLS.items():
        if not (HERE / src).is_file():
            continue
        d = outdir / pool
        d.mkdir()
        run(base + ['--crate-name', crate] + LIB_FLAGS + extra +
            ['--extern', f'ob_stubs={stubs}', '-L', f'dependency={outdir}', str(HERE / src), '--out-dir', str(d)])
        for p in sorted(d.glob('*.rcgu.o')):
            for sym, body, rels in object_functions(p.read_bytes()):
                out.append((pool, sym, body, rels))
    if (HERE / JEM[0]).is_file():
        d = outdir / 'jem'
        d.mkdir()
        run(base + JEM_FLAGS + ['--crate-name', JEM[1], '--crate-type=rlib', '-C', 'relocation-model=pie',
                                '-C', 'codegen-units=1', str(HERE / JEM[0]), '--out-dir', str(d)])
        (d / 'main.rs').write_text(JEM_MAIN, encoding="utf-8")
        run(base + JEM_FLAGS + ['--crate-type=bin', '--extern', f'{JEM[1]}={d / ("lib" + JEM[1] + ".rlib")}',
                                '-L', f'dependency={d}', '-C', 'lto=thin', '-C', 'save-temps', '--emit=obj,link',
                                '-C', 'link-arg=-Wl,--unresolved-symbols=ignore-all', str(d / 'main.rs'),
                                '--out-dir', str(d)])
        for p in sorted(d.glob(f'main.{JEM[1]}.*.rcgu.o')):
            for sym, body, rels in object_functions(p.read_bytes()):
                out.append(('jem', sym, body, rels))
    return out


def target_of(sym):
    m = re.search(r'_t([0-9a-f]{7})(?:_[a-z0-9]+)?(?:17h[0-9a-f]{16}E|\$|E|\d)', sym)
    return int(m.group(1), 16) if m else None


def generate():
    data, text, fde_end = load_target()
    occ = occupied_intervals()
    cands = candidates()
    with tempfile.TemporaryDirectory(prefix='re006-obfde-') as tmp:
        fns = build(tmp)
    matched, unmatched, confirms = {}, [], []
    for pool, sym, body, rels in fns:
        ok, dep = classify(sym, pool)
        d = re.search(r"_dup_([0-9a-f]{7})", sym)
        if ok and d:
            # Independent confirmation of an FDE already registered by another packet: compared and
            # reported, never emitted as a window of this packet.
            s = int(d.group(1), 16)
            tgt = tbytes(data, text, s, fde_end[s])
            res = compare(body, tgt, rels) if len(body) == len(tgt) else None
            nd = len(res["non_relocation_difference_offsets"]) if res else None
            confirms.append("CONFIRM %#x (%d B, already registered elsewhere): built %d B, "
                            "non-relocation differences %s" % (s, len(tgt), len(body), nd))
            continue
        s = target_of(sym)
        if not ok or s is None:
            continue
        if s not in cands or fde_end.get(s) != cands[s][0] or overlaps(occ, s, cands[s][0]):
            raise SystemExit(f'{sym}: target {s:#x} is not an uncovered complete candidate FDE')
        e = cands[s][0]
        tgt = tbytes(data, text, s, e)
        res = None
        if len(body) == len(tgt) and all(r['kind'] in (2, 4, 9, 41, 42) for r in rels):
            masked = {k for r in rels for k in range(r['offset'], r['offset'] + 4)}
            if len(body) >= MIN_BYTES and len(body) - len(masked) >= MIN_UNMASKED:
                res = compare(body, tgt, rels)
        if res and res['relocation_qualified']:
            if s in matched:
                raise SystemExit(f'two bodies match {s:#x}')
            matched[s] = (pool, sym, dep, body, rels, res)
        else:
            unmatched.append({'target_start': f'{s:#x}', 'target_bytes': len(tgt), 'compiled_symbol': sym,
                              'pool': pool, 'built_bytes': len(body),
                              'non_relocation_differences': (len(res['non_relocation_difference_offsets'])
                                                             if res else None)})
    unmatched = [u for u in unmatched if int(u['target_start'], 16) not in matched]
    twins = dict()
    for t, c in sorted(TWINS.items()):
        if c not in matched or t in matched:
            continue
        pool, sym, dep, body, rels, _ = matched[c]
        e = t + len(body)
        if t not in cands or fde_end.get(t) != e or cands[t][0] != e or overlaps(occ, t, e):
            raise SystemExit('twin %#x: not an uncovered complete candidate FDE of %d B' % (t, len(body)))
        why = twin_check(data, text, t, c, body, rels)
        if why:
            raise SystemExit('twin %#x of %#x: %s' % (t, c, why))
        matched[t] = (pool, sym, dep, body, rels, compare(body, tbytes(data, text, t, e), rels))
        twins[t] = c
    unmatched = [u for u in unmatched if int(u['target_start'], 16) not in matched]
    bodies, index = bytearray(), {}
    for s in sorted(matched, key=body_order):
        body = matched[s][3]
        if sha(body) not in index:
            index[sha(body)] = len(bodies)
            bodies += body
    windows, relocs, records = [], [], []
    for i, s in enumerate(sorted(matched)):
        pool, sym, dep, body, rels, res = matched[s]
        e = s + len(body)
        bs = sha(body)
        if bs not in index:
            index[bs] = len(bodies)
            bodies += body
        lead = cands[s][1].split(':', 1)[1]
        w = {
            'id': f'{PREFIX}{s:x}',
            'label': (f'{label(sym)} (RE-006 order-book reconstruction; lead {lead})' if dep is None else
                      f'{label(sym)} sysroot generic instantiated by reconstructed order-book code (lead {lead})'),
            'component': COMPONENT,
            'target': 'node115',
            'start': s,
            'end': e,
            'target_body_sha256': sha(tbytes(data, text, s, e)),
            'source': {'path': f'{REL}/bodies.bin', 'encoding': 'binary', 'offset': index[bs], 'body_sha256': bs},
            'source_kind': 'first-party rebuild' if dep is None else 'sysroot-crate rebuild',
            'boundary_basis': ('Complete .eh_frame .text FDE matched to an independently authored rustc 1.95.0 '
                               'ThinLTO order-book reconstruction (RE-006)'),
            'evidence': f'{REL}/README.md',
            'relocations': {'path': f'{REL}/windows.json', 'pointer': ['relocations', i]},
        }
        if dep is not None:
            w['dependency'] = dep
        if s in twins:
            w['label'] = w['label'].replace(' (RE-006', ' [twin instance of %#x, equal callees and data] (RE-006' % twins[s], 1)
        windows.append(w)
        relocs.append(rels)
        records.append({'id': w['id'], 'compiled_symbol': sym, 'pool': pool, 'bytes': len(body),
                        'raw_equal_bytes': res['raw_equal_bytes'], 'relocation_bytes': res['relocation_bytes'],
                        'non_relocation_difference_offsets': [], 'attribution_lead': cands[s][1]})
    for rec in records:
        t = int(rec['id'][len(PREFIX):], 16)
        if t in twins:
            rec['twin_of'] = '%#x' % twins[t]
    total = sum(w['end'] - w['start'] for w in windows)
    raw = sum(r['raw_equal_bytes'] for r in records)
    doc = {
        'schema_version': 1,
        'work_item': HERE.name,
        'target': {'path': TARGET, 'sha256': TARGET_SHA256},
        'toolchain': TOOLCHAIN,
        'profile': PROFILE,
        'window_prefix': PREFIX,
        'summary': {'windows': len(windows), 'bytes': total, 'raw_equal_bytes': raw,
                    'unique_bodies': len(index), 'bodies_bin_bytes': len(bodies),
                    'bodies_bin_sha256': sha(bytes(bodies))},
        'windows': windows,
        'relocations': relocs,
        'records': records,
        'unmatched_attempts': sorted(unmatched, key=lambda u: (u['target_start'], u['compiled_symbol'])),
    }
    (HERE / 'bodies.bin').write_bytes(bytes(bodies))
    (HERE / 'windows.json').write_text(json.dumps(doc, indent=1) + '\n', encoding="utf-8")
    print(f'GENERATED {len(windows)} windows / {total} B ({raw} raw-equal), {len(index)} unique bodies, '
          f'{len(unmatched)} unmatched attempts')
    for c in confirms:
        print(c)


def rebuild():
    with tempfile.TemporaryDirectory(prefix='re006-obfde-') as tmp:
        return {sha(body) for _, _, body, _ in build(tmp)}


def verify(do_rebuild=False, doc=None, bodies=None, quiet=False):
    data, text, fde_end = load_target()
    occ = occupied_intervals()
    cands = candidates()
    doc = doc or json.loads((HERE / 'windows.json').read_text(encoding="utf-8"))
    bodies = bodies if bodies is not None else (HERE / 'bodies.bin').read_bytes()
    sm = doc['summary']
    if doc['target']['sha256'] != TARGET_SHA256:
        raise ValueError('target digest mismatch')
    if sha(bodies) != sm['bodies_bin_sha256'] or len(bodies) != sm['bodies_bin_bytes']:
        raise ValueError('bodies.bin digest mismatch')
    rebuilt = rebuild() if do_rebuild else None
    ws = doc['windows']
    if len(ws) != sm['windows'] or len(doc['relocations']) != len(ws) or len(doc['records']) != len(ws):
        raise ValueError('window count mismatch')
    keys = {'id', 'label', 'component', 'target', 'start', 'end', 'target_body_sha256', 'source',
            'source_kind', 'boundary_basis', 'evidence', 'relocations'}
    seen, prev, total, raw = set(), -1, 0, 0
    for i, w in enumerate(ws):
        dep = w.get('dependency')
        rec = doc['records'][i]
        if set(w) != keys | ({'dependency'} if dep is not None else set()) or w['id'] in seen \
                or w['id'] != f'{PREFIX}{w["start"]:x}' or rec['id'] != w['id']:
            raise ValueError(f'bad window entry {w.get("id")}')
        if w['component'] != COMPONENT or w['target'] != 'node115':
            raise ValueError(f'{w["id"]} bad owner')
        if classify(rec['compiled_symbol'], rec['pool']) != (True, dep) or \
                w['source_kind'] != ('first-party rebuild' if dep is None else 'sysroot-crate rebuild'):
            raise ValueError(f'{w["id"]} attribution does not match compiled symbol')
        seen.add(w['id'])
        s, e = w['start'], w['end']
        if s < prev:
            raise ValueError(f'unsorted/overlapping {w["id"]}')
        prev = e
        if fde_end.get(s) != e or cands.get(s, (None,))[0] != e:
            raise ValueError(f'{w["id"]} is not a complete candidate FDE')
        named = target_of(rec['compiled_symbol'])
        if 'twin_of' in rec:
            twin_verify(data, text, s, named, rec, bodies, w, doc['relocations'][i])
            named = s
        if named != s:
            raise ValueError(f'{w["id"]} symbol names another target')
        if overlaps(occ, s, e):
            raise ValueError(f'{w["id"]} overlaps research/byte-windows.json')
        if w['relocations'] != {'path': f'{REL}/windows.json', 'pointer': ['relocations', i]}:
            raise ValueError(f'{w["id"]} relocation pointer mismatch')
        src = w['source']
        body = bodies[src['offset']:src['offset'] + (e - s)]
        if len(body) != e - s or sha(body) != src['body_sha256'] or src['path'] != f'{REL}/bodies.bin':
            raise ValueError(f'{w["id"]} body mismatch')
        if rebuilt is not None and src['body_sha256'] not in rebuilt:
            raise ValueError(f'{w["id"]} body not reproduced by rebuild')
        tgt = tbytes(data, text, s, e)
        if sha(tgt) != w['target_body_sha256']:
            raise ValueError(f'{w["id"]} target digest mismatch')
        rels = doc['relocations'][i]
        if any(r['kind'] not in (2, 4, 9, 41, 42) for r in rels):
            raise ValueError(f'{w["id"]} unsupported relocation kind')
        masked = {k for r in rels for k in range(r['offset'], r['offset'] + 4)}
        if len(body) < MIN_BYTES or len(body) - len(masked) < MIN_UNMASKED:
            raise ValueError(f'{w["id"]} below size/mask gate')
        res = compare(body, tgt, rels)
        if not res['relocation_qualified'] or res['raw_equal_bytes'] != rec['raw_equal_bytes']:
            raise ValueError(f'{w["id"]} compare failed')
        total += e - s
        raw += res['raw_equal_bytes']
    if total != sm['bytes'] or raw != sm['raw_equal_bytes']:
        raise ValueError('aggregate mismatch')
    if not quiet:
        print(f'PASS: {len(ws)}/{len(ws)} complete-FDE windows relocation-qualified, {total} B '
              f'({raw}/{total} raw-equal), 0 non-relocation diffs, 0 overlaps, rebuild={do_rebuild}')
    return len(ws), total, raw


def diff(addr):
    import difflib
    from capstone import CS_ARCH_X86, CS_MODE_64, Cs
    md = Cs(CS_ARCH_X86, CS_MODE_64)

    def norm(body):
        out = []
        for i in md.disasm(body, 0):
            op = 'REL' if 'rip' in i.op_str or i.mnemonic == 'call' else i.op_str
            out.append(f'{i.mnemonic} {op}'.strip())
        return out

    data, text, fde_end = load_target()
    tgt = tbytes(data, text, addr, fde_end[addr])
    with tempfile.TemporaryDirectory() as d:
        built = [(sym, body) for _, sym, body, _ in build(d) if target_of(sym) == addr]
    if not built:
        raise SystemExit(f'no built body named for {addr:#x}')
    for sym, body in built:
        lines = list(difflib.unified_diff(norm(tgt), norm(body), 'target', 'built', n=1, lineterm=''))
        changed = sum(1 for x in lines[2:] if x[:1] in '+-')
        print(f'{addr:#x} target {len(tgt)} B, built {sym} {len(body)} B, {changed} changed lines')
        print('\n'.join(lines))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--generate', action='store_true')
    ap.add_argument('--verify', action='store_true')
    ap.add_argument('--rebuild', action='store_true')
    ap.add_argument('--diff', type=lambda x: int(x, 16))
    a = ap.parse_args()
    if a.diff is not None:
        diff(a.diff)
    elif a.generate:
        generate()
    else:
        try:
            verify(a.rebuild)
        except ValueError as exc:
            raise SystemExit(f'FAIL: {exc}')


if __name__ == '__main__':
    main()
