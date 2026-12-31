"""Static #115 Vec serializer comparison, using the Write packet's ELF readers."""
import argparse
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
PARENT = HERE.parent / 'RE-011-i3918-evm-vec-dynamic-23326f0'
spec = importlib.util.spec_from_file_location('dynamic', PARENT / 'verify.py')
dynamic = importlib.util.module_from_spec(spec)
spec.loader.exec_module(dynamic)
dispatch = dynamic.dispatch
ROOT, SHA = dispatch.ROOT, dispatch.SHA
digest, build, check = dispatch.digest, dispatch.build, dispatch.check

BODIES = {'Legacy': ('legacy', 0x2331e60, 0x23365a8),
          'Eip2930': ('tx2930', 0x2332ac0, 0x2336780)}
CALLS = {k: dynamic.CALLS[k] for k in ('small', 'big', 'key', 'amount', 'access', 'input', 'reserve')}
CALLS.update(map=0x25e7540, array=0x25e7c10, kind=0x26e5590)


def _strict_object_pairs_226_0334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def compare(node, obj):
    ends = {r['start']: r['end'] for r in dispatch.eh_frame_records(node)[1]}
    check(ends[0x2336410] == 0x2336a72, 'envelope extent')
    records, bindings, bodies = [], {}, bytearray()
    for variant, (name, start, call) in BODIES.items():
        key = variant.encode()
        site = call-4096
        stores = b'\xc7\x44\x31\x03' + key[3:] + b'\xc7\x04\x31' + key[:4]
        if variant == 'Legacy':
            stores = b'\x66\xc7\x44\x31\x04' + key[4:] + b'\xc7\x04\x31' + key[:4]
        check(node[site-17-len(stores):site-17] == stores, 'variant stores')
        check(node[site] == 0xe8 and dispatch.dest(node, site+1, 4096) == start, 'caller')
        body, relocs = dispatch.extract(obj, name)
        row = dynamic.qualify(node, start, ends[start], body, relocs, bindings, CALLS)
        records.append(dict(row, name=name, variant=variant, call=call, source_offset=len(bodies)))
        bodies.extend(body)
    check(set(CALLS.values()) <= set(bindings.values()), 'missing call')
    return dict(node_sha256=SHA, bindings=bindings, records=records), bytes(bodies)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--rebuild', action='store_true', required=True)
    parser.parse_args()
    node = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    check(digest(node) == SHA, 'node digest')
    print('node115', SHA)
    (ROOT / 'work').mkdir(exist_ok=True)
    src = (HERE / 'tx.rs').read_text()
    report, bodies = compare(node, build(src))
    for r in report['records']:
        print(r['variant'], hex(r['start']), r['end']-r['start'], 'bytes, raw equal',
              r['raw_equal'], 'relocations', len(r['relocations']), 'non-reloc diffs 0')
    print('distinct destinations', len(report['bindings']))
    for i, old, new, reason in [
            (0, 'as u8 != 0', 'as u64 != 0', 'non-relocation difference'),
            (0, '[0xc0]', '[0xc1]', 'non-relocation difference'),
            (1, '"gas"', '"Gas"', 'key literal'),
            (1, 'header(s, 8)?', 'header(s, 7)?', 'non-relocation difference')]:
        row = report['records'][i]
        check(old in src, 'missing control')
        body, relocs = dispatch.extract(build(src.replace(old, new)), row['name'])
        try:
            dynamic.qualify(node, row['start'], row['end'], body, relocs, {}, CALLS)
        except ValueError as exc:
            check(str(exc) == reason, str(exc))
            print('rejected', new, reason)
        else:
            raise ValueError('control passed')
    check(report == json.loads((HERE / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_226_0334), 'records changed')
    check(bodies == (HERE / 'bodies.bin').read_bytes(), 'object bytes changed')
    print('rebuild matches records and unmodified object bodies')


if __name__ == '__main__':
    main()
