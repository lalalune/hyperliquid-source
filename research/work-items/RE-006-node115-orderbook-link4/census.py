#!/usr/bin/env python3
"""RE-006 four-address link FDEs (0x55c1110, 0x2c51ab0, layout L 0x55c1580) rebuilt with the node #115
workspace profile (ThinLTO, jemalloc). These are unmatched same-extent candidates: same length and
relocation fields, a few bytes differ outside relocations (recorded per window).

The harness is the RE-006-node115-orderbook-perp-order-quote harness plus link4.rs, link4l.rs,
link4map.rs, link4reg.rs and the ext send/err stand-ins.

--generate   build harness/ and rewrite windows.json + bodies.bin
--verify     re-derive every window from bodies.bin + the target (default)
--rebuild    with --verify: also rebuild harness/ and require every committed body
--register   run register.py (shard research/byte-windows/fp-orderbook.json) and re-pin the evidence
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
PREFIX = 'node115-re006-oblink4-'
COMPONENT = 'assets'
CRATES = ('hl_re006_ob_l1', 'hl_re006_ob_book', 'hl_re006_ob_top')
TOOLCHAIN = 'rustc 1.95.0 (59807616e 2026-04-14)'
TRIPLE = 'x86_64-unknown-linux-gnu'
KINDS = {2, 4, 9, 41, 42}  # PC32, PLT32, GOTPCREL, GOTPCRELX, REX_GOTPCRELX
MIN_BYTES, MIN_UNMASKED = 64, 48
MAX_DIFF = 16  # same-extent candidates: at most this many bytes may differ outside relocations
PINNED = ('README.md', 'windows.json', 'bodies.bin')

# target FDE -> symbol pattern, label, and the address of a direct call to it in #115 (call_site)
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
    return {}


def in_scope(data, text, ends, closure, t, s):
    """The target is reached by a direct call at the recorded call site."""
    site = int(t['call_site'], 16)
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
    return res if len(res['non_relocation_difference_offsets']) <= MAX_DIFF else None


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
    with tempfile.TemporaryDirectory(prefix='re006-oblink4-') as tmp:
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
            raise SystemExit(f'{key}: no exact-extent candidate body for {t["symbol"]}')
        sym, body, rels, res = hit
        bs = sha(body)
        if bs not in index:
            index[bs] = len(bodies)
            bodies += body
        nd = res['non_relocation_difference_offsets']
        tail = (f'; unmatched same-extent candidate, {len(nd)} bytes differ outside relocations ({t["residual"]})'
                if nd else '')
        w = {
            'id': f'{PREFIX}{s:x}', 'label': f'{t["label"]}{tail} ({s:#x})',
            'component': COMPONENT, 'target': 'node115', 'start': s, 'end': e, 'target_body_sha256': sha(tgt),
            'source': {'path': f'{REL}/bodies.bin', 'encoding': 'binary', 'offset': index[bs], 'body_sha256': bs},
            'source_kind': 'sysroot-crate rebuild' if t.get('dependency') else 'first-party rebuild',
            'boundary_basis': ('Complete .eh_frame .text FDE matched to an independently authored rustc 1.95.0 '
                               'workspace-ThinLTO reconstruction (RE-006) of the same length with the same relocation '
                               'fields; bytes that differ outside relocations are listed in windows.json records'),
            'evidence': f'{REL}/README.md',
            'relocations': {'path': f'{REL}/windows.json', 'pointer': ['relocations', len(windows)]},
        }
        if t.get('dependency'):
            w['dependency'] = t['dependency']
        windows.append(w)
        relocs.append(rels)
        records.append({'id': w['id'], 'compiled_symbol': sym, 'bytes': len(body),
                        'raw_equal_bytes': res['raw_equal_bytes'], 'relocation_bytes': res['relocation_bytes'],
                        'non_relocation_difference_offsets': res['non_relocation_difference_offsets']})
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
        with tempfile.TemporaryDirectory(prefix='re006-oblink4-') as tmp:
            rebuilt = {(re.sub(r'17h[0-9a-f]{16}E$', '', s), sha(b)) for s, b, _ in build(tmp)}
    total = raw = nrd = 0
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
        if res is None or res['raw_equal_bytes'] != rec['raw_equal_bytes'] or \
                res['non_relocation_difference_offsets'] != rec['non_relocation_difference_offsets']:
            raise ValueError(f'{wid}: comparison failed')
        if rebuilt is not None and \
                (re.sub(r'17h[0-9a-f]{16}E$', '', rec['compiled_symbol']), sha(body)) not in rebuilt:
            raise ValueError(f'{wid}: body not reproduced by the rebuild')
        total += e - s
        raw += res['raw_equal_bytes']
        nrd += len(res['non_relocation_difference_offsets'])
    if (total, raw) != (sm['bytes'], sm['raw_equal_bytes']):
        raise ValueError('aggregate mismatch')
    if not quiet:
        print(f'PASS: {len(ws)} complete-FDE windows, {total} B ({raw} raw-equal), '
              f'{nrd} bytes differing outside relocations, rebuild={rebuild}')
    return len(ws), total, raw


def shard_rows(reg):
    return [w for x in reg.get('shards', []) for w in json.loads((ROOT / x).read_text(encoding='utf-8'))['windows']]


def registry_rows():
    reg = json.loads((ROOT / 'research/byte-windows.json').read_text(encoding='utf-8'))
    return [w for w in reg['windows'] + shard_rows(reg) if w['target'] == 'node115']


def register():
    r = subprocess.run([sys.executable, str(HERE / 'register.py')], cwd=ROOT)
    if r.returncode:
        raise SystemExit(r.returncode)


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
