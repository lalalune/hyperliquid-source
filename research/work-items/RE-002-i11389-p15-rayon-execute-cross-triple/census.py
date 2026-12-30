#!/usr/bin/env python3
"""RE-002 issue 11389 (vendored-crates-p15, taken from the p20 list): node 115 0x5663a50, rayon-core 1.12.1
<StackJob<SpinLatch, F, R> as Job>::execute for the in_worker_cross job of ThreadPool::install, where the install
closure captures one reference r, reads t = *(r + 0x450) and returns R::B(t+0x18, t+0x20, t+0x10): a three-word
variant of a 160-byte enum R whose dataful variant starts with a Vec (niche tags 0x8000000000000000.., the old
result is dropped by an out-of-line drop_in_place::<JobResult<R>>). Rebuilt from the harness in this directory
(ThinLTO, 16 codegen units, overflow checks); S, T and R are layout stand-ins, not the node types.
Census code copied from RE-002-i11389-p20-rayon-execute-cross-now; TARGETS, PREFIX, SHARD, the window label and this
docstring differ.

--generate DEPS [DEPS2]  compare harness builds with the node 115 FDEs in TARGETS,
                         require identical bodies from all builds, write bodies.bin, records.json and the shard
(no option)              recompute every result from bodies.bin and the target, and print where every relocation
                         field of the node points (direct targets and GOT slots, with the registered window there)
--rebuild DEPS           also require every recorded body in a fresh build
--survey DEPS            control: for every target, the best same-name body of another build (any length)
"""
import argparse
import bisect
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, load_registry  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

REL = HERE.relative_to(ROOT).as_posix()
TARGET = "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PREFIX = 'node115-i11389-p15-rayon-execute-cross-triple-'
SHARD = "research/byte-windows/dep-p15-rayon-execute-cross-triple.json"
TARGETS = {
    0x5663a50: "7execute",
}
EVIDENCE_ONLY = {}
CRATE = {'rayon_core': 'rayon-core (1.12.1)'}
WIDTH4 = (2, 4, 9, 22, 23, 41, 42)  # 22 = R_X86_64_GOTTPOFF (rayon WORKER_THREAD_STATE, relaxed IE->LE by the linker); 23 = R_X86_64_TPOFF32 (rayon WorkerThread and std panic-count TLS slots)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def require(ok, text):
    if not ok:
        print('FAIL: ' + text)
        sys.exit(1)


class Image:
    def __init__(self):
        self.data = (ROOT / TARGET).read_bytes()
        require(digest(self.data) == SHA, 'target digest')
        self.sec = {s['name']: s for s in sections(self.data)}
        self.fdes = {f['start']: f['end'] for f in fde_extents(self.data)[1] if f['section'] == '.text'}

    def read(self, start, end):
        s = self.sec['.text']
        require(s['address'] <= start <= end <= s['address'] + s['size'], 'outside .text: %x' % start)
        return self.data[s['offset'] + start - s['address']:s['offset'] + end - s['address']]


def functions(obj):
    """Yield (symbol, body, relocations) for every function that has a section of its own."""
    e_shoff, = struct.unpack_from("<Q", obj, 40)
    size, count, names_at = struct.unpack_from("<HHH", obj, 58)
    sh = [struct.unpack_from("<IIQQQQIIQQ", obj, e_shoff)]
    count = count or sh[0][5]
    names_at = sh[0][6] if names_at == 0xffff else names_at
    sh = [struct.unpack_from("<IIQQQQIIQQ", obj, e_shoff + i * size) for i in range(count)]

    def text(table, at):
        begin = sh[table][4] + at
        return obj[begin:obj.index(b"\0", begin)].decode()
    symtab = next(i for i, s in enumerate(sh) if s[1] == 2)
    extended = next((s for s in sh if s[1] == 18), None)
    symbols, owners = [], {}
    for i in range(sh[symtab][5] // 24):
        name, info, _, shndx, value, length = struct.unpack_from("<IBBHQQ", obj, sh[symtab][4] + 24 * i)
        if shndx == 0xffff:
            shndx, = struct.unpack_from("<I", obj, extended[4] + 4 * i)
        label = text(sh[symtab][6], name)
        if not label and 0 < shndx < count:
            label = re.sub(r"^\.text\.", "", text(names_at, sh[shndx][0]))
        symbols.append(label)
        if info & 15 == 2 and length and value == 0 and 0 < shndx < count and length == sh[shndx][5]:
            owners.setdefault(shndx, []).append(label)
    relocations = {}
    for s in sh:
        if s[1] == 4 and s[7] in owners:
            for at in range(s[4], s[4] + s[5], 24):
                offset, info, addend = struct.unpack_from("<QQq", obj, at)
                relocations.setdefault(s[7], []).append((offset, info & 0xffffffff, addend, symbols[info >> 32]))
    for i, labels in owners.items():
        yield sorted(labels)[0], obj[sh[i][4]:sh[i][4] + sh[i][5]], sorted(relocations.get(i, []))


def compiled(directory):
    rows = {}
    for path in sorted(Path(directory).glob('rj-*.o')):
        if path.read_bytes()[:4] != b'\x7fELF':
            continue
        for symbol, body, rel in functions(path.read_bytes()):
            symbol = re.sub(r'\.llvm\.\d+', '', symbol)
            if any(stem in symbol for stem in TARGETS.values()) and all(t in WIDTH4 for _, t, _, _ in rel):
                key = (body, tuple((o, t, a, re.sub(r'\.llvm\.\d+', '', s)) for o, t, a, s in rel))
                rows.setdefault(key, set()).add(symbol)
    require(rows, 'no harness objects in ' + str(directory))
    return rows


def plain(fields):
    return [dict(offset=o, width=4, type=t, addend=a, symbol=s, **({'relaxation': 'gottpoff-ie-le'} if t == 22 else {}))
            for o, t, a, s in fields]


def occupied():
    spans = sorted((w['start'], w['end']) for w in load_registry(ROOT)['windows']
                   if w['target'] == 'node115' and not w['id'].startswith(PREFIX))
    starts = [a for a, _ in spans]

    def check(a, b):
        i = bisect.bisect_right(starts, a)
        return (i > 0 and spans[i - 1][1] > a) or (i < len(spans) and spans[i][0] < b)
    return check


def links(records):
    """Each relocation field of #115 resolves to one address: P + field - addend. Inside one window a symbol must
    resolve to one address, and two different named functions must never share an address. #115 keeps several
    copies of some callees and data (one per codegen unit), so one symbol may resolve to different addresses in
    different windows; those are counted, not refused."""
    by_symbol, by_address, inner = {}, {}, []
    for r, code in records:
        local = {}
        for f in r['relocations']:
            field, = struct.unpack_from('<i', code, f['offset'])
            if f['type'] == 23:  # TPOFF32: the field holds the TLS offset itself, not a PC-relative value
                value, key = field - f['addend'], ('tls', f['symbol'])
            elif f['type'] == 22:  # GOTTPOFF relaxed to mov imm32: the field holds the TLS offset (addend -4 dropped)
                value, key = field, ('tls', f['symbol'])
            else:
                value = r['start'] + f['offset'] + field - f['addend']
                key = ('got' if f['type'] in (9, 41, 42) else 'pc', f['symbol'])
            local.setdefault(key, set()).add(value)
            by_symbol.setdefault(key, set()).add(value)
            if not f['symbol'].startswith('.'):
                by_address.setdefault((key[0], value), set()).add(f['symbol'])
        inner += ['%x %s' % (r['start'], k[1]) for k, v in local.items() if len(v) > 1]
    merged = sorted(sorted(v)[0] for v in by_address.values() if len(v) > 1)
    split = sum(1 for v in by_symbol.values() if len(v) > 1)
    return len(by_symbol), split, inner + merged


def owner(symbol):
    return next(c for k, c in CRATE.items() if k in symbol)


def generate(image, builds):
    found = [compiled(d) for d in builds]
    for other in found[1:]:
        require(set(other) == set(found[0]), 'the builds emit different bodies')
    rows, taken = found[0], occupied()
    ordered = sorted(rows.items(), key=lambda kv: sorted(kv[1])[0])
    models, index, records, controls = [], {}, [], 0
    for start, stem in sorted(TARGETS.items()):
        end = image.fdes[start]
        require(taken(start, end) == (start in EVIDENCE_ONLY), 'registration state: %x' % start)
        code, fits = image.read(start, end), []
        for (body, fields), symbols in ordered:
            symbol = sorted(symbols)[0]
            if len(body) != len(code) or stem not in symbol:
                continue
            if compare(body, code, plain(fields))['relocation_qualified']:
                fits.append((body, fields, symbol))
            else:
                controls += 1
        require(len(fits) == 1, 'expected one fitting body for %x, got %d' % (start, len(fits)))
        body, fields, symbol = fits[0]
        if (body, fields) not in index:
            index[body, fields] = len(models)
            models.append(dict(symbol=symbol, body=body, fields=fields))
        result = compare(body, code, plain(fields))
        records.append(dict(start=start, end=end, target_sha256=digest(code), model=index[body, fields],
                            raw_equal=result['raw_equal_bytes'], relocations=plain(fields),
                            already_registered=EVIDENCE_ONLY.get(start)))
    blob, out = bytearray(), []
    for m in models:
        out.append(dict(symbol=m['symbol'], offset=len(blob), length=len(m['body']), body_sha256=digest(m['body']),
                        relocations=plain(m['fields'])))
        blob += m['body']
    return bytes(blob), dict(target_sha256=SHA, models=out, records=records, rejected_same_length_bodies=controls)


def windows(doc):
    out = []
    for r in doc['records']:
        if r['already_registered']:
            continue
        m = doc['models'][r['model']]
        name = re.sub(r'17h[0-9a-f]{16}E$', '', m['symbol'])
        out.append(dict(id='%s%x' % (PREFIX, r['start']),
                        label='%s %s (in_worker_cross job of ThreadPool::install, SpinLatch; F captures one reference, R = 160-byte enum, three-word niche variant from *(r+0x450); R is a layout stand-in)' % (owner(m['symbol']), name),
                        component='foundation', dependency='vendored-crates', target='node115', start=r['start'], end=r['end'],
                        target_body_sha256=r['target_sha256'],
                        source=dict(path=REL + '/bodies.bin', encoding='binary', offset=m['offset'], length=m['length'],
                                    body_sha256=m['body_sha256']),
                        source_kind='published-crate rebuild (rayon-core 1.12.1 generic with layout stand-in types)',
                        boundary_basis='Complete .eh_frame .text FDE; rustc 1.95.0 ThinLTO build of unmodified rayon-core 1.12.1, '
                                       'overflow checks, 16 codegen units',
                        evidence=REL + '/records.json',
                        relocations=dict(path=REL + '/records.json', pointer=['models', r['model'], 'relocations'])))
    return dict(schema_version=1, windows=out)


def check(image, blob, doc):
    require(doc['target_sha256'] == SHA, 'records target')
    for m in doc['models']:
        require(digest(blob[m['offset']:m['offset'] + m['length']]) == m['body_sha256'], 'model digest')
    seen, pairs = set(), []
    require(sorted(r['start'] for r in doc['records']) == sorted(TARGETS), 'record set')
    for r in doc['records']:
        m, at = doc['models'][r['model']], '%x' % r['start']
        body = blob[m['offset']:m['offset'] + m['length']]
        require(image.fdes.get(r['start']) == r['end'] == r['start'] + len(body), 'extent ' + at)
        code = image.read(r['start'], r['end'])
        require(digest(code) == r['target_sha256'], 'target bytes ' + at)
        require(r['relocations'] == m['relocations'], 'relocations ' + at)
        require(TARGETS[r['start']] in m['symbol'], 'symbol ' + at)
        result = compare(body, code, r['relocations'])
        require(result['relocation_qualified'] and result['raw_equal_bytes'] == r['raw_equal'], 'compare ' + at)
        require(r['already_registered'] == EVIDENCE_ONLY.get(r['start']), 'registration ' + at)
        require(r['start'] not in seen, 'duplicate ' + at)
        seen.add(r['start'])
        pairs.append((r, code))
    count, split, bad = links(pairs)
    require(not bad, 'inconsistent relocation targets: %s' % bad)
    return (len(doc['records']), sum(r['end'] - r['start'] for r in doc['records']),
            sum(r['raw_equal'] for r in doc['records']), count, split)


def relative_relocations(image):
    """GOT slot -> target from the R_X86_64_RELATIVE entries of .rela.dyn."""
    s, out = image.sec['.rela.dyn'], {}
    for at in range(s['offset'], s['offset'] + s['size'], 24):
        offset, info, addend = struct.unpack_from('<QQq', image.data, at)
        if info & 0xffffffff == 8:
            out[offset] = addend
    return out


def callees(image, doc):
    """Print where every relocation field of the node points, and the registered window that starts there."""
    labels = {w['start']: w['id'] for w in load_registry(ROOT)['windows'] if w['target'] == 'node115'}
    got = relative_relocations(image)
    for r in doc['records']:
        code = image.read(r['start'], r['end'])
        for f in r['relocations']:
            field, = struct.unpack_from('<i', code, f['offset'])
            if f['type'] in (22, 23):  # TLS: the field holds the thread-pointer offset (signed)
                print('  %x+%d tls %s -> fs:%d' % (r['start'], f['offset'], f['symbol'][:90], field))
                continue
            value = r['start'] + f['offset'] + field - f['addend']
            kind = 'got' if f['type'] in (9, 41, 42) else 'pc'
            final = got.get(value) if kind == 'got' else value
            print('  %x+%d %s %s -> %x%s %s' % (r['start'], f['offset'], kind, f['symbol'][:90], value,
                  ' (slot holds %x)' % final if kind == 'got' and final else '',
                  labels.get(final, '') if final else ''))


def survey(image, directory):
    rows = compiled(directory)
    for start, stem in sorted(TARGETS.items()):
        code, best = image.read(start, image.fdes[start]), (False, -1, 0)
        for (body, fields), symbols in rows.items():
            if stem in sorted(symbols)[0]:
                if len(body) == len(code):
                    r = compare(body, code, plain(fields))
                    best = max(best, (r['relocation_qualified'], r['raw_equal_bytes'], len(body)))
                else:
                    best = max(best, (False, -1, len(body)))
        print('%x %d bytes: qualified %s, raw-equal %d, closest body length %d' % ((start, len(code)) + best))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--generate', nargs='+')
    ap.add_argument('--rebuild')
    ap.add_argument('--survey')
    a = ap.parse_args()
    image = Image()
    if a.survey:
        survey(image, a.survey)
        return
    if a.generate:
        blob, doc = generate(image, a.generate)
        (HERE / 'bodies.bin').write_bytes(blob)
        (HERE / 'records.json').write_text(json.dumps(doc, indent=1) + '\n', encoding="utf-8")
        (ROOT / SHARD).write_text(json.dumps(windows(doc), indent=1) + '\n', encoding="utf-8")
    blob, doc = (HERE / 'bodies.bin').read_bytes(), json.loads((HERE / 'records.json').read_text(encoding="utf-8"))
    require(json.loads((ROOT / SHARD).read_text(encoding="utf-8")) == windows(doc), 'shard differs from records')
    n, size, raw, count, split = check(image, blob, doc)
    callees(image, doc)
    if a.rebuild:
        rows = compiled(a.rebuild)
        for m in doc['models']:
            body = blob[m['offset']:m['offset'] + m['length']]
            fields = tuple((f['offset'], f['type'], f['addend'], f['symbol']) for f in m['relocations'])
            require((body, fields) in rows, 'fresh build lacks ' + m['symbol'])
        print('fresh build contains all %d bodies' % len(doc['models']))
    new = [r for r in doc['records'] if not r['already_registered']]
    print('%d records, %d bytes, %d raw-equal, %d compiled bodies, %d relocation symbols consistent '
          '(%d of them resolve to per-copy addresses), %d same-name same-length bodies rejected'
          % (n, size, raw, len(doc['models']), count, split,
                                                       doc['rejected_same_length_bodies']))
    print('%d new windows, %d bytes, %d raw-equal; already registered elsewhere: %s'
          % (len(new), sum(r['end'] - r['start'] for r in new), sum(r['raw_equal'] for r in new),
             ', '.join(sorted(v for v in EVIDENCE_ONLY.values())) or 'none'))


if __name__ == '__main__':
    main()
