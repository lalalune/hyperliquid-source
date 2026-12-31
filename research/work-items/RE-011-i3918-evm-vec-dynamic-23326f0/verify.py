"""Static #115 Vec serializer comparison, using the Write packet's ELF readers."""
import argparse
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
PARENT = HERE.parent / 'RE-011-i3918-evm-tx-write-2331bf0'
spec = importlib.util.spec_from_file_location('dispatch', PARENT / 'verify.py')
dispatch = importlib.util.module_from_spec(spec)
spec.loader.exec_module(dispatch)
ROOT, SHA = dispatch.ROOT, dispatch.SHA
digest, build, check = dispatch.digest, dispatch.build, dispatch.check

# Call sites in the Vec envelope, immediately following overlapping key stores.
BODIES = {'Eip1559': (0x23326f0, 0x2336698), 'Eip4844': (0x2333450, 0x233670c),
          'Eip7702': (0x2333850, 0x2336620)}
CALLS = dict(small=0x29feb10, big=0x2967e20, key=0x25e8bf0, recipient=0x233b510,
             destination=0x233a300, access=0x233b630, amount=0x233aff0, input=0x233b960,
             hashes=0x233a3b0, blob_fee=0x233a4f0, authorizations=0x2339e80,
             reserve=0x231e050)


def _strict_object_pairs_220_0034(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def qualify(node, start, end, body, relocs, bindings, calls=CALLS):
    target = node[start-4096:end-4096]
    check(len(body) == len(target), 'extent')
    covered = set()
    for r in relocs:
        off, sym = r['offset'], r['object_symbol']
        check(3 <= off <= len(body)-4 and body[off:off+4] == bytes(4), 'operand')
        check(not covered.intersection(range(off, off+4)), 'overlap')
        covered.update(range(off, off+4))
        addr = dispatch.dest(target, off, start)
        if 'data' in r:
            check(r['kind'] == 2 and body[off-3:off] in (b'\x48\x8d\x35', b'\x48\x8d\x15'),
                  'expected key LEA')
            key = bytes.fromhex(r['data'])
            check(key and node[addr:addr+len(key)] == key, 'key literal')
        else:
            check(r['kind'] == 4 and body[off-1] == 0xe8, 'expected direct call')
            if 'RawVecInner' in sym and 'do_reserve_and_handle' in sym:
                role = 'reserve'
            else:
                role, = (k for k in calls if f'_ZN2tx{len(k)}{k}17h' in sym)
            check(addr == calls[role], 'wrong callee')
        check(bindings.setdefault(sym, addr) == addr and
              len(set(bindings.values())) == len(bindings), 'non-bijective binding')
    diffs = [i for i, (a, b) in enumerate(zip(body, target)) if a != b]
    check(covered.issuperset(diffs), 'non-relocation difference')
    return dict(start=start, end=end, target_sha256=digest(target), source_body_sha256=digest(body),
                raw_equal=len(body)-len(diffs), raw_diff_offsets=diffs, non_reloc_diffs=0,
                relocations=relocs)


def compare(node, obj):
    ends = {r['start']: r['end'] for r in dispatch.eh_frame_records(node)[1]}
    check(ends[0x2336410] == 0x2336a72, 'envelope extent')
    records, bindings, bodies = [], {}, bytearray()
    for variant, (start, call) in BODIES.items():
        name = 'tx' + variant[3:]
        key = variant.encode()
        site = call-4096
        stores = b'\xc7\x44\x31\x03' + key[3:] + b'\xc7\x04\x31' + key[:4]
        check(node[site-32:site-17] == stores, 'variant stores')
        check(node[site] == 0xe8 and dispatch.dest(node, site+1, 4096) == start, 'caller')
        body, relocs = dispatch.extract(obj, name)
        row = qualify(node, start, ends[start], body, relocs, bindings)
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
    row = report['records'][1]
    for old, new, reason in [('header(s, 11)?', 'header(s, 10)?', 'non-relocation difference'),
                             ('"maxFeePerGas"', '"maxFeePerGAs"', 'key literal'),
                             ('hashes(s, &t.hashes)?', 'access(s, &t.hashes)?', 'wrong callee')]:
        check(old in src, 'missing control')
        body, relocs = dispatch.extract(build(src.replace(old, new)), row['name'])
        try:
            qualify(node, row['start'], row['end'], body, relocs, {})
        except ValueError as exc:
            check(str(exc) == reason, str(exc))
            print('rejected', new, reason)
        else:
            raise ValueError('control passed')
    check(report == json.loads((HERE / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_220_0034), 'records changed')
    check(bodies == (HERE / 'bodies.bin').read_bytes(), 'object bytes changed')
    print('rebuild matches records and unmodified object bodies')


if __name__ == '__main__':
    main()
