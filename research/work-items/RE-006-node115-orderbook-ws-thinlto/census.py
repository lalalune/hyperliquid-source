#!/usr/bin/env python3
"""RE-006 order-book FDEs rebuilt with the node #115 workspace profile (ThinLTO, jemalloc).

--generate   build harness/ and rewrite windows.json + bodies.bin
--verify     re-derive every window from bodies.bin + the target (default)
--rebuild    with --verify: also rebuild harness/ and require every committed body
--register   replace this packet's windows in research/byte-windows.json and re-pin its evidence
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
ROOT = next(p for p in HERE.parents if (p / 'artifacts/node/115/hl-node').is_file())
REL = HERE.relative_to(ROOT).as_posix()
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

TARGET = 'artifacts/node/115/hl-node'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
CLOSURE = 'research/work-items/RE-006-node115-orderbook-closure/records.json'
PREFIX = 'node115-re006-obws-'
COMPONENT = 'orderbook'
CRATES = ('hl_re006_ob_l1', 'hl_re006_ob_book', 'hl_re006_ob_top')
TOOLCHAIN = 'rustc 1.95.0 (59807616e 2026-04-14)'
TRIPLE = 'x86_64-unknown-linux-gnu'
KINDS = {2, 4, 9, 41, 42}  # PC32, PLT32, GOTPCREL, GOTPCRELX, REX_GOTPCRELX
MIN_BYTES, MIN_UNMASKED = 64, 48
PINNED = ('README.md', 'windows.json', 'bodies.bin')

# target FDE -> symbol pattern, label, sysroot dependency or None, and for a helper that is not
# itself a closure FDE the closure FDE, or other target here, that calls it and the call address
TARGETS = json.loads((HERE / 'targets.json').read_text(encoding="utf-8"))


def sha(b):
    return hashlib.sha256(b).hexdigest()


def load_target():
    data = (ROOT / TARGET).read_bytes()
    if sha(data) != TARGET_SHA256:
        raise SystemExit('target SHA-256 mismatch')
    text = next(s for s in sections(data) if s['name'] == '.text')
    ends = {f['start']: f['end'] for f in fde_extents(data)[1] if f['section'] == '.text'}
    return data, text, ends


def tbytes(data, text, s, e):
    off = text['offset'] + s - text['address']
    return data[off:off + (e - s)]


def closure_fdes():
    doc = json.loads((ROOT / CLOSURE).read_text(encoding="utf-8"))
    if doc['target_binary']['sha256'] != TARGET_SHA256:
        raise SystemExit('closure digest mismatch')
    rows = doc['core_book_slab_fdes'] + doc['books_rs_caller_fdes'] + doc['extra_business_fdes']
    return {int(r['start'], 16): int(r['end'], 16) for r in rows}


def in_scope(data, text, ends, closure, t, s):
    """A closure FDE, or the target of a verified direct call inside the named in-scope FDE."""
    if 'caller' not in t:
        return closure.get(s) == ends.get(s)
    fde, site = (int(x, 16) for x in t['caller'])
    end = closure.get(fde, 0)
    up = TARGETS.get(f'{fde:#x}')
    if not end and fde != s and up and 'caller' in up:
        end = ends[fde] if in_scope(data, text, ends, closure, up, fde) else 0
    if not fde <= site <= end - 5:
        return False
    ins = tbytes(data, text, site, site + 5)
    return ins[0] == 0xe8 and site + 5 + struct.unpack('<i', ins[1:])[0] == s


def occupied():
    return sorted((w['start'], w['end']) for w in registry_rows() if not w['id'].startswith(PREFIX))


def overlaps(iv, s, e):
    i = bisect.bisect_left(iv, (e, 0))
    return any(b > s for _, b in iv[max(0, i - 64):i])


def object_functions(obj):
    """Yield (symbols, body, relocations) for every STT_FUNC filling its own section."""
    shoff = struct.unpack_from('<Q', obj, 40)[0]
    entsize, num, _ = struct.unpack_from('<HHH', obj, 58)
    num = num or struct.unpack_from('<IIQQQQIIQQ', obj, shoff)[5]
    shs = [struct.unpack_from('<IIQQQQIIQQ', obj, shoff + i * entsize) for i in range(num)]
    symtab = next(s for s in shs if s[1] == 2)
    strtab = shs[symtab[6]][4]
    xs = next((s for s in shs if s[1] == 18), None)
    rela = {s[7]: s for s in shs if s[1] == 4}
    names = {}
    for i in range(symtab[5] // 24):
        nm, info, _, shndx, value, size = struct.unpack_from('<IBBHQQ', obj, symtab[4] + i * 24)
        if info & 15 != 2 or not size:
            continue
        if shndx == 0xffff and xs:
            shndx = struct.unpack_from('<I', obj, xs[4] + 4 * i)[0]
        if 0 < shndx < num and value == 0 and size == shs[shndx][5]:
            o = strtab + nm
            names.setdefault(shndx, []).append(obj[o:obj.index(b'\0', o)].decode())
    for sec, syms in names.items():
        sh, r, rels = shs[sec], rela.get(sec), []
        for pos in range(r[4], r[4] + r[5], 24) if r else ():
            o, info, a = struct.unpack_from('<QQq', obj, pos)
            rels.append({'offset': o, 'width': 4, 'kind': info & 0xffffffff, 'addend': a})
        yield sorted(syms), obj[sh[4]:sh[4] + sh[5]], sorted(rels, key=lambda x: x['offset'])


def build(target_dir):
    """Build harness/; return [(symbol, body, relocations)] of the post-ThinLTO harness objects."""
    ver = subprocess.run(['rustc', '+1.95.0', '--version'], capture_output=True, text=True, check=True).stdout
    if ver.strip() != TOOLCHAIN:
        raise SystemExit(f'unexpected toolchain: {ver}')
    env = {k: v for k, v in os.environ.items() if not k.startswith('CARGO_PROFILE')}
    env.update(RUSTFLAGS='-C save-temps', CARGO_TARGET_DIR=str(target_dir))
    r = subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--target', TRIPLE, '--offline', '--locked'],
                       cwd=HERE / 'harness', env=env, capture_output=True, text=True)
    if r.returncode:
        raise SystemExit(r.stderr[-4000:])
    out = []
    deps = Path(target_dir) / TRIPLE / 'release/deps'
    for p in sorted(p for c in CRATES for p in deps.glob(f'hl_re006_ob_bin-*.{c}-*.rcgu.o')):
        for syms, body, rels in object_functions(p.read_bytes()):
            out += [(s, body, rels) for s in syms]
    if not out:
        raise SystemExit('no post-ThinLTO harness objects found')
    return out


def qualify(body, tgt, rels):
    """compare() result when the body is an exact-extent, relocation-qualified match."""
    if len(body) != len(tgt) or len(body) < MIN_BYTES or any(r['kind'] not in KINDS for r in rels):
        return None
    masked = {k for r in rels for k in range(r['offset'], r['offset'] + 4)}
    if len(body) - len(masked) < MIN_UNMASKED:
        return None
    res = compare(body, tgt, rels)
    return res if res['relocation_qualified'] else None


def pick(fns, pattern, tgt):
    for sym, body, rels in fns:
        if re.search(pattern, sym):
            res = qualify(body, tgt, rels)
            if res:
                return sym, body, rels, res
    return None


def generate():
    data, text, ends = load_target()
    closure, occ = closure_fdes(), occupied()
    with tempfile.TemporaryDirectory(prefix='re006-obws-') as tmp:
        fns = build(tmp)
    bodies, index, windows, relocs, records = bytearray(), {}, [], [], []
    for key in sorted(TARGETS, key=lambda k: int(k, 16)):
        s, t = int(key, 16), TARGETS[key]
        e = ends.get(s)
        if e is None or not in_scope(data, text, ends, closure, t, s) or overlaps(occ, s, e):
            raise SystemExit(f'{key}: not an uncovered complete FDE in scope')
        tgt = tbytes(data, text, s, e)
        hit = pick(fns, t['symbol'], tgt)
        if hit is None:
            raise SystemExit(f'{key}: no exact-extent relocation-qualified body for {t["symbol"]}')
        sym, body, rels, res = hit
        bs = sha(body)
        if bs not in index:
            index[bs] = len(bodies)
            bodies += body
        w = {
            'id': f'{PREFIX}{s:x}', 'label': f'{t["label"]} (RE-006 order-book reconstruction)',
            'component': COMPONENT, 'target': 'node115', 'start': s, 'end': e, 'target_body_sha256': sha(tgt),
            'source': {'path': f'{REL}/bodies.bin', 'encoding': 'binary', 'offset': index[bs], 'body_sha256': bs},
            'source_kind': 'sysroot-crate rebuild' if t.get('dependency') else 'first-party rebuild',
            'boundary_basis': ('Complete .eh_frame .text FDE matched to an independently authored rustc 1.95.0 '
                               'workspace-ThinLTO order-book reconstruction (RE-006)'),
            'evidence': f'{REL}/README.md',
            'relocations': {'path': f'{REL}/windows.json', 'pointer': ['relocations', len(windows)]},
        }
        if t.get('dependency'):
            w['dependency'] = t['dependency']
        windows.append(w)
        relocs.append(rels)
        records.append({'id': w['id'], 'compiled_symbol': sym, 'bytes': len(body),
                        'raw_equal_bytes': res['raw_equal_bytes'], 'relocation_bytes': res['relocation_bytes']})
    doc = {
        'schema_version': 1, 'work_item': HERE.name, 'target': {'path': TARGET, 'sha256': TARGET_SHA256},
        'toolchain': TOOLCHAIN, 'window_prefix': PREFIX,
        'summary': {'windows': len(windows), 'bytes': sum(r['bytes'] for r in records),
                    'raw_equal_bytes': sum(r['raw_equal_bytes'] for r in records),
                    'first_party_windows': sum('dependency' not in w for w in windows),
                    'first_party_bytes': sum(w['end'] - w['start'] for w in windows if 'dependency' not in w),
                    'unique_bodies': len(index), 'bodies_bin_sha256': sha(bytes(bodies))},
        'windows': windows, 'relocations': relocs, 'records': records,
    }
    (HERE / 'bodies.bin').write_bytes(bytes(bodies))
    (HERE / 'windows.json').write_text(json.dumps(doc, indent=1) + '\n', encoding="utf-8")
    print('GENERATED', json.dumps(doc['summary']))


def verify(rebuild=False, doc=None, bodies=None, quiet=False):
    data, text, ends = load_target()
    closure, occ = closure_fdes(), occupied()
    doc = doc or json.loads((HERE / 'windows.json').read_text(encoding="utf-8"))
    bodies = (HERE / 'bodies.bin').read_bytes() if bodies is None else bodies
    sm, ws = doc['summary'], doc['windows']
    if doc['target']['sha256'] != TARGET_SHA256 or sha(bodies) != sm['bodies_bin_sha256']:
        raise ValueError('digest mismatch')
    if not len(ws) == len(doc['relocations']) == len(doc['records']) == sm['windows'] == len(TARGETS):
        raise ValueError('window count mismatch')
    rebuilt = None
    if rebuild:
        with tempfile.TemporaryDirectory(prefix='re006-obws-') as tmp:
            rebuilt = {(re.sub(r'17h[0-9a-f]{16}E$', '', s), sha(b)) for s, b, _ in build(tmp)}
    total = raw = 0
    prev = -1
    for i, (w, rels, rec) in enumerate(zip(ws, doc['relocations'], doc['records'])):
        s, e, wid = w['start'], w['end'], w['id']
        t = TARGETS.get(f'{s:#x}')
        if t is None or wid != f'{PREFIX}{s:x}' or rec['id'] != wid or s < prev:
            raise ValueError(f'{wid}: bad identity or order')
        prev = e
        if (w['target'], w['component']) != ('node115', COMPONENT) or w.get('dependency') != t.get('dependency'):
            raise ValueError(f'{wid}: bad ownership')
        if not re.search(t['symbol'], rec['compiled_symbol']):
            raise ValueError(f'{wid}: compiled symbol does not belong to this target')
        if ends.get(s) != e or not in_scope(data, text, ends, closure, t, s) or overlaps(occ, s, e):
            raise ValueError(f'{wid}: not an otherwise uncovered complete FDE in scope')
        if w['relocations'] != {'path': f'{REL}/windows.json', 'pointer': ['relocations', i]}:
            raise ValueError(f'{wid}: relocation pointer mismatch')
        o = w['source']['offset']
        body, tgt = bodies[o:o + e - s], tbytes(data, text, s, e)
        if sha(body) != w['source']['body_sha256'] or sha(tgt) != w['target_body_sha256']:
            raise ValueError(f'{wid}: body digest mismatch')
        res = qualify(body, tgt, rels)
        if res is None or res['raw_equal_bytes'] != rec['raw_equal_bytes']:
            raise ValueError(f'{wid}: comparison failed')
        if rebuilt is not None and \
                (re.sub(r'17h[0-9a-f]{16}E$', '', rec['compiled_symbol']), sha(body)) not in rebuilt:
            raise ValueError(f'{wid}: body not reproduced by the rebuild')
        total += e - s
        raw += res['raw_equal_bytes']
    if (total, raw) != (sm['bytes'], sm['raw_equal_bytes']):
        raise ValueError('aggregate mismatch')
    if not quiet:
        print(f'PASS: {len(ws)} complete-FDE windows, {total} B ({raw} raw-equal), '
              f'0 non-relocation differences, rebuild={rebuild}')
    return len(ws), total, raw


def shard_rows(reg):
    return [w for x in reg.get('shards', []) for w in json.loads((ROOT / x).read_text(encoding='utf-8'))['windows']]


def registry_rows():
    reg = json.loads((ROOT / 'research/byte-windows.json').read_text(encoding='utf-8'))
    return [w for w in reg['windows'] + shard_rows(reg) if w['target'] == 'node115']


def edit_json(path, change):
    """Apply `change` to a compact JSON file, keeping its committed non-ASCII escaping."""
    text = path.read_text(encoding='utf-8')
    doc = json.loads(text)

    def dump(d, ascii_only):
        tail = '\n' if text.endswith('\n') else ''
        return json.dumps(d, separators=(',', ':'), ensure_ascii=ascii_only) + tail
    ascii_only = next((a for a in (False, True) if dump(doc, a) == text), None)
    if ascii_only is None:
        raise SystemExit(f'{path.name}: round trip differs; refusing to rewrite')
    change(doc)
    new = dump(doc, ascii_only)
    if new != text:
        path.write_text(new, encoding='utf-8')
    return doc


def register():
    """Replace this packet's rows, skipping windows that another packet already covers."""
    path = ROOT / 'research/byte-windows.json'
    doc = json.loads((HERE / 'windows.json').read_text(encoding="utf-8"))

    def drop(d):
        d['windows'] = [w for w in d['windows'] if not w['id'].startswith(PREFIX)]
    for shard in json.loads(path.read_text(encoding='utf-8')).get('shards', []):
        if PREFIX in (ROOT / shard).read_text(encoding='utf-8'):
            edit_json(ROOT / shard, drop)
    held = [r for r in registry_rows() if not r['id'].startswith(PREFIX)]
    rows = [w for w in doc['windows']
            if not any(r['start'] < w['end'] and w['start'] < r['end'] for r in held)]

    def add(d):
        drop(d)
        d['windows'] += rows
        for name in PINNED:
            d['evidence_sha256'][f'{REL}/{name}'] = sha((HERE / name).read_bytes())
    edit_json(path, add)
    print(f'registered {len(rows)} of {len(doc["windows"])} windows under {PREFIX}*')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for flag in ('--generate', '--verify', '--rebuild', '--register'):
        ap.add_argument(flag, action='store_true')
    a = ap.parse_args()
    if a.generate:
        generate()
    try:
        verify(a.rebuild)
    except ValueError as exc:
        raise SystemExit(f'FAIL: {exc}')
    if a.register:
        register()


if __name__ == '__main__':
    main()
