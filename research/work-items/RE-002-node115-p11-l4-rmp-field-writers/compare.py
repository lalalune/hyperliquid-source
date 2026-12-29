#!/usr/bin/env python3
"""Compare four rmp-serde 1.3.0 serialize_field bodies of the L4 order MessagePack writer 0x25ddf30 with node 115.

compare.py                 replay bodies.bin and comparison.json against the target
compare.py --build OUT     select the compiled bodies from the objects of build.sh OUT and require the stored result
compare.py --build OUT --write   store the result (bodies.bin, comparison.json) and write the byte-window shard
"""
import argparse
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare, digest, require  # noqa: E402

BASE = runpy.run_path(str(HERE.parent / 'RE-002-node115-p11-price-key-rmp/rebuild.py'), run_name='p11_base')
Image, read_object, refers, callee_ok = BASE['Image'], BASE['read_object'], BASE['refers'], BASE['callee_ok']
NODE = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SHARD = ROOT / 'research/byte-windows/fp-p11-l4-rmp-field-writers.json'
PROBES = 'research/work-items/RE-001-node115-function-owners/direct-'
DEPS = '/target/x86_64-unknown-linux-gnu/release/deps/alt_action_harness-*.alt_action_harness.*-cgu.*.rcgu.o'
# (target start, build subdirectory, object glob, compiled symbol prefix, field, value type, source)
TARGETS = [
    (0x260e470, 'px', 'px/release/deps/l4_app-*.l4_rmp_user-*.rcgu.o.rcgu.o',
     '_ZN93_$LT$rmp_serde..encode..Compound$LT$W$C$C$GT$$u20$as$u20$serde_core..ser..SerializeStruct$GT$15serialize_field',
     'triggerPx / origSz', 'price newtype over f64, text from an out-of-line formatter (GOT call)', REL + '/harness'),
    (0x260eef0, 'tif', 'tif' + DEPS, '_ZN18alt_action_harness7dynamic', 'tif', 'Option<Tif>, 5 unit variants, Tif::serialize tail call',
     PROBES + 'dynamic-tif/probe.rs'),
    (0x260ee30, 'cloid', 'cloid' + DEPS, '_ZN18alt_action_harness7dynamic', 'cloid', 'Option<Cloid([u8; 16])>, impl-serde 0.4.0 serialize_raw',
     PROBES + 'dynamic-cloid/probe.rs'),
    (0x260fa80, 'children', 'children' + DEPS, '_ZN18alt_action_harness8children', 'children', 'Vec of the order record (collect_seq)',
     PROBES + 'direct-children/probe.rs'),
]


def select(image, out):
    records = []
    for start, sub, pattern, prefix, field, value, source in TARGETS:
        size = image.ends[start] - start
        found = []
        objs = sorted(Path(out).glob(pattern))
        require(objs, 'no objects for ' + sub)
        for path in objs:
            funcs = read_object(path)
            sizes = {n: len(b) for n, b, _ in funcs}
            for name, body, fields in funcs:
                if not name.startswith(prefix) or len(body) != size:
                    continue
                masked = {f['offset'] + i for f in fields for i in range(4)}
                target = image.body(start)
                if any(body[i] != target[i] for i in range(size) if i not in masked):
                    continue
                lit = [refers(image, start, f) for f in fields]
                calls = [callee_ok(image, start, f, sizes) for f in fields]
                if False in lit or False in calls:
                    continue
                found.append(dict(start=start, end=start + size, build=sub, symbol=name, field=field, value=value, source=source,
                                  checked_literals=lit.count(True), callees_on_fde_starts=sum(c is not None for c in calls),
                                  operands=sorted({f['refers'][1] if f['refers'][0] == 'symbol' else f['refers'][0] for f in fields}),
                                  relocations=[{k: f[k] for k in ('offset', 'width', 'kind', 'addend')} for f in fields], body=body))
        require(len({digest(r['body']) for r in found}) == 1, '%s: %d distinct equal bodies' % (sub, len(found)))
        records.append(found[0])
        print('%-8s %s %d B equal outside %d relocation fields: %s' % (sub, hex(start), size, len(found[0]['relocations']), found[0]['symbol']))
    return records


def store(records):
    data, out = bytearray(), []
    for r in records:
        r = dict(r, source_offset=len(data), source_body_sha256=digest(r['body']))
        data += r.pop('body')
        out.append(r)
    return out, bytes(data)


def measure(image, stored, data):
    total = dict(functions=0, bytes=0, raw_equal=0, negative_controls_failed_as_expected=0)
    for r in stored:
        size = r['end'] - r['start']
        require(image.ends.get(r['start']) == r['end'], '%x is not a whole FDE' % r['start'])
        body, target = data[r['source_offset']:r['source_offset'] + size], image.body(r['start'])
        require(digest(body) == r['source_body_sha256'], 'source body')
        require(compare(body, target, r['relocations'])['relocation_qualified'], '%x differs outside relocations' % r['start'])
        masked = {f['offset'] + i for f in r['relocations'] for i in range(4)}
        for i in range(size):  # every unmasked byte flip must fail
            if i in masked:
                continue
            flip = bytearray(body)
            flip[i] ^= 1
            require(not compare(bytes(flip), target, r['relocations'])['relocation_qualified'], 'corruption control')
            total['negative_controls_failed_as_expected'] += 1
        require(not compare(body, image.at(r['start'] + 1, size), r['relocations'])['relocation_qualified'], 'shift control')
        total['negative_controls_failed_as_expected'] += 1
        total['functions'] += 1
        total['bytes'] += size
        total['raw_equal'] += sum(a == b for a, b in zip(body, target))
    return total


def register(stored):
    rows = []
    for i, r in enumerate(stored):
        rows.append(dict(
            id='node115-p11-l4-rmp-field-%x' % r['start'],
            label='rmp-serde 1.3.0 Compound::serialize_field (struct-as-map) for the %s field of the L4 order MessagePack writer 0x25ddf30: %s' % (r['field'], r['value']),
            component='foundation', dependency='vendored-crates', target='node115', start=r['start'], end=r['end'],
            target_body_sha256=digest(IMAGE.body(r['start'])),
            source=dict(path=REL + '/bodies.bin', encoding='binary', offset=r['source_offset'], length=r['end'] - r['start'],
                        body_sha256=r['source_body_sha256']),
            source_kind='published-crate rebuild (rmp-serde 1.3.0, serde 1.0.229, rustc 1.95.0)',
            boundary_basis='Complete #115 .text FDE; compiled STT_FUNC of equal length; bytes outside relocation fields equal; '
                           'literal operands checked; direct calls land on FDE starts',
            evidence=REL + '/comparison.json',
            relocations=dict(path=REL + '/comparison.json', pointer=['records', i, 'relocations'])))
    SHARD.write_text(json.dumps(dict(schema_version=1, windows=rows), separators=(',', ':')) + '\n', encoding="utf-8")
    index_path = ROOT / 'research/byte-windows.json'
    index = json.loads(index_path.read_text(encoding="utf-8"))
    shard = SHARD.relative_to(ROOT).as_posix()
    if shard not in index['shards']:
        index['shards'] = sorted(index['shards'] + [shard])
    for name in ('bodies.bin', 'comparison.json'):
        index['evidence_sha256'][REL + '/' + name] = digest((HERE / name).read_bytes())
    index['evidence_sha256'] = dict(sorted(index['evidence_sha256'].items()))
    index_path.write_text(json.dumps(index, separators=(',', ':')) + '\n', encoding="utf-8")
    print('registered', len(rows), 'windows', sum(r['end'] - r['start'] for r in stored), 'bytes in', shard)


def main():
    global IMAGE
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--build', metavar='OUT')
    ap.add_argument('--write', action='store_true')
    a = ap.parse_args()
    IMAGE = Image(NODE.read_bytes())
    document, bodies = HERE / 'comparison.json', HERE / 'bodies.bin'
    if a.build:
        stored, data = store(select(IMAGE, a.build))
        if a.write:
            document.write_text(json.dumps(dict(target_sha256=SHA, records=stored), indent=1) + '\n', encoding="utf-8")
            bodies.write_bytes(data)
        else:
            old = json.loads(document.read_text(encoding="utf-8"))['records']
            require([(r['start'], r['source_body_sha256']) for r in old] == [(r['start'], r['source_body_sha256']) for r in stored],
                    'build differs from stored result')
            print('build reproduces the stored result')
    stored = json.loads(document.read_text(encoding="utf-8"))['records']
    print(json.dumps(measure(IMAGE, stored, bodies.read_bytes())))
    if a.write:
        register(stored)


if __name__ == '__main__':
    main()
