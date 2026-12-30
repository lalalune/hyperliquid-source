#!/usr/bin/env python3
"""RE-002 #11389: revm 41.0.0 host::log (4 instances), control::return_inner, JournalInner::discard_tx and
Bytecode::new_eip7702 (3 copies) of node #115, rebuilt from the RE-002-i11389-revm-rand harness (alloy-primitives rand)
at the codegen-unit count in UNITS.

--generate N=DEPS ..     compare harness builds made with N codegen units (sh build.sh N OUT) with the #115 FDE
                         of every target whose UNITS is N; builds with the same N must emit identical bodies;
                         writes bodies.bin, records.json and the shard
(no option)              recompute every result from bodies.bin and the target
--rebuild N=DEPS         also require the bodies of every N-unit record in a fresh N-unit build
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
PREFIX = "node115-revm-rand-units-"
SHARD = "research/byte-windows/dep-revm-rand-units.json"
TARGETS = {
    0x29929D0: "4host3log",
    0x2992F00: "4host3log",
    0x2993350: "4host3log",
    0x2993720: "4host3log",
    0x29990C0: "7control12return_inner",
    0x2970360: "10discard_tx",
    0x2977710: "11new_eip7702",
    0x4325E80: "11new_eip7702",
    0x5469110: "11new_eip7702",
}
UNITS = {0x29929D0: 2, 0x2992F00: 2, 0x2993350: 2, 0x2993720: 2, 0x29990C0: 2, 0x2970360: 1,
         0x2977710: 4, 0x4325E80: 4, 0x5469110: 4}
OPCODE = {}
CRATE = {"revm_interpreter": "revm-interpreter (41.0.0)", "revm_context7journal": "revm-context (41.0.0)",
         "revm_bytecode": "revm-bytecode (41.0.0)"}
IDENTITY = {"revm_interpreter": "vendored-crates:revm-interpreter", "revm_context7journal": "vendored-crates:revm-context",
            "revm_bytecode": "vendored-crates:revm-bytecode"}
WIDTH4 = (2, 4, 9, 41, 42)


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
    for path in sorted(Path(directory).glob('hl_node115_revm_w18_bin-*.rcgu.o')):
        for symbol, body, rel in functions(path.read_bytes()):
            symbol = re.sub(r'\.llvm\.\d+', '', symbol)
            if any(stem in symbol for stem in TARGETS.values()) and all(t in WIDTH4 for _, t, _, _ in rel):
                key = (body, tuple((o, t, a, re.sub(r'\.llvm\.\d+', '', s)) for o, t, a, s in rel))
                rows.setdefault(key, set()).add(symbol)
    require(rows, 'no harness objects in ' + str(directory))
    return rows


def plain(fields):
    return [dict(offset=o, width=4, type=t, addend=a, symbol=s) for o, t, a, s in fields]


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
            value = r['start'] + f['offset'] + field - f['addend']
            key = ('got' if f['type'] in (9, 41, 42) else 'pc', f['symbol'])
            local.setdefault(key, set()).add(value)
            by_symbol.setdefault(key, set()).add(value)
            if not f['symbol'].startswith('.'):
                # Builds with different codegen-unit counts get different crate metadata, so one function carries a
                # different symbol hash per unit count; compare names without the hash.
                by_address.setdefault((key[0], value), set()).add(re.sub(r'17h[0-9a-f]{16}E$', '', f['symbol']))
        inner += ['%x %s' % (r['start'], k[1]) for k, v in local.items() if len(v) > 1]
    merged = sorted(sorted(v)[0] for v in by_address.values() if len(v) > 1)
    split = sum(1 for v in by_symbol.values() if len(v) > 1)
    return len(by_symbol), split, inner + merged


def owner(symbol):
    return next(c for k, c in CRATE.items() if k in symbol)


def conflicts(fields, chosen):
    stem = lambda s: re.sub(r'17h[0-9a-f]{16}E$', '', s)
    known = {stem(s) for s in chosen}
    return sum(1 for f in fields if f[3] not in chosen and stem(f[3]) in known)


def generate(image, builds):
    found = {}
    for item in builds:
        units, directory = item.split("=", 1)
        found.setdefault(int(units), []).append(compiled(directory))
    for group in found.values():
        for other in group[1:]:
            require(set(other) == set(group[0]), "the builds emit different bodies")
    taken = occupied()
    models, index, records, controls, chosen = [], {}, [], 0, set()
    for start, stem in sorted(TARGETS.items()):
        require(UNITS[start] in found, "no %d-unit build given" % UNITS[start])
        ordered = sorted(found[UNITS[start]][0].items(), key=lambda kv: sorted(kv[1])[0])
        end = image.fdes[start]
        require(not taken(start, end), 'already registered: %x' % start)
        code, fits = image.read(start, end), []
        for (body, fields), symbols in ordered:
            symbol = sorted(symbols)[0]
            if len(body) != len(code) or stem not in symbol:
                continue
            if compare(body, code, plain(fields))['relocation_qualified']:
                fits.append((body, fields, symbol))
            else:
                controls += 1
        # The inspector and plain instruction tables instantiate the same handler twice; those bodies are byte-identical
        # and differ only in the hash of a relocation symbol, so they count as one fit (the first symbol is kept).
        shapes = {(b, tuple((o, t, a, re.sub(r'17h[0-9a-f]{16}E$', '', s)) for o, t, a, s in f)) for b, f, _ in fits}
        require(len(shapes) == 1, 'expected one fitting body for %x, got %d' % (start, len(shapes)))
        # Among such twins keep the one whose relocation symbols agree with the symbols already chosen, so that
        # one #115 address never maps to two hashes of the same function.
        body, fields, symbol = min(fits, key=lambda x: (conflicts(x[1], chosen), x[2]))
        chosen.update(f[3] for f in fields)
        if (body, fields) not in index:
            index[body, fields] = len(models)
            models.append(dict(symbol=symbol, body=body, fields=fields))
        result = compare(body, code, plain(fields))
        records.append(dict(start=start, end=end, codegen_units=UNITS[start], target_sha256=digest(code), model=index[body, fields],
                            raw_equal=result['raw_equal_bytes'], relocations=plain(fields)))
    blob, out = bytearray(), []
    for m in models:
        out.append(dict(symbol=m['symbol'], offset=len(blob), length=len(m['body']), body_sha256=digest(m['body']),
                        relocations=plain(m['fields'])))
        blob += m['body']
    return bytes(blob), dict(target_sha256=SHA, models=out, records=records, rejected_same_length_bodies=controls)


def windows(doc):
    out = []
    for r in doc['records']:
        m = doc['models'][r['model']]
        name = re.sub(r'17h[0-9a-f]{16}E$', '', m['symbol'])
        out.append(dict(id='%s%x' % (PREFIX, r['start']),
                        label='%s %s%s' % (owner(m['symbol']), name,
                                              ' (%s)' % OPCODE[r['start']] if r['start'] in OPCODE else ''),
                        component='evm', dependency='vendored-crates',
                        dependency_identity=next(v for k, v in IDENTITY.items() if k in m['symbol']), target='node115', start=r['start'], end=r['end'],
                        target_body_sha256=r['target_sha256'],
                        source=dict(path=REL + '/bodies.bin', encoding='binary', offset=m['offset'], length=m['length'],
                                    body_sha256=m['body_sha256']),
                        source_kind='published-crate rebuild',
                        boundary_basis=('Complete .eh_frame .text FDE; rustc 1.95.0 ThinLTO build (codegen-units = %d) of unmodified revm 41.0.0 '
                                       'with ruint 1.20.0 (the only cached release that fits all 32 z_vendor/ruint panic locations of node 115) '
                                       'and revm features optional_block_gas_limit, optional_eip3607, optional_no_base_fee, alloy-primitives feature rand') % r['codegen_units'],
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
        require(r['start'] not in seen, 'duplicate ' + at)
        seen.add(r['start'])
        pairs.append((r, code))
    count, split, bad = links(pairs)
    require(not bad, 'inconsistent relocation targets: %s' % bad)
    return (len(doc['records']), sum(r['end'] - r['start'] for r in doc['records']),
            sum(r['raw_equal'] for r in doc['records']), count, split)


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
    if a.rebuild:
        units, directory = a.rebuild.split("=", 1)
        rows, n = compiled(directory), 0
        for r in doc["records"]:
            if r["codegen_units"] == int(units):
                m = doc["models"][r["model"]]
                body = blob[m["offset"]:m["offset"] + m["length"]]
                fields = tuple((f["offset"], f["type"], f["addend"], f["symbol"]) for f in m["relocations"])
                require((body, fields) in rows, "fresh build lacks " + m["symbol"])
                n += 1
        print("fresh %s-unit build contains the bodies of all %d %s-unit records" % (units, n, units))
    print('%d windows, %d bytes, %d raw-equal, %d compiled bodies, %d relocation symbols consistent '
          '(%d of them resolve to per-copy addresses), %d same-name same-length bodies rejected'
          % (n, size, raw, len(doc['models']), count, split,
                                                       doc['rejected_same_length_bodies']))


if __name__ == '__main__':
    main()
