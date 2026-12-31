"""Rebuild the inner writers and verify the parent call sites and tail calls."""
import argparse
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
PARENT = HERE.parent / 'RE-011-i3918-evm-tx-fields-2339dc0'
spec = importlib.util.spec_from_file_location('dispatch', PARENT / 'verify.py')
fields = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fields)
dispatch = fields.dispatch
ROOT, SHA = dispatch.ROOT, dispatch.SHA
digest, build, check = dispatch.digest, dispatch.build, dispatch.check
# Rust name -> ELF entry and leaf role. Xrefs are from the existing field trace.
FIELDS = dict(root=(0x233b840, 'hash'), bloom=(0x233b900, 'filter'),
              blob=(0x233a5b0, 'optional'))
LEAVES = dict(hash=0x298c640, filter=0x298a920, optional=0x2967a00)


def _strict_object_pairs_224_0234(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def compare(node, obj):
    import csv
    ends = {r['start']: r['end'] for r in dispatch.eh_frame_records(node)[1]}
    check(ends[0x22daf00] == 0x22db3a6, 'header extent')
    trace = HERE.parent / 'evm-tx-rmp-struct-serializers-115' / 'fields.tsv'
    with trace.open() as f:
        rows = [r for r in csv.DictReader(f, delimiter='\t') if r['body'] == '0x22daf00']
    records, bindings, bodies = [], {}, bytearray()
    for name, (start, leaf) in FIELDS.items():
        callers = [int(r['call_site'], 16) for r in rows if int(r['callee'], 16) == start]
        check(len(callers) == (2 if name == 'root' else 1), 'caller count')
        for call in callers:
            check(0x22daf00 <= call <= 0x22db3a6-5 and node[call-4096] == 0xe8 and
                  dispatch.dest(node, call-4095, 4096) == start, 'caller')
        body, relocs = fields.extract(obj, name)
        end = ends[start]
        target = node[start-4096:end-4096]
        check(len(body) == len(target), 'extent')
        covered, roles = set(), set()
        for r in relocs:
            off, sym = r['offset'], r['object_symbol']
            check(3 <= off <= len(body)-4 and body[off:off+4] == bytes(4), 'operand')
            check(not covered.intersection(range(off, off+4)), 'overlap')
            covered.update(range(off, off+4))
            dest = dispatch.dest(target, off, start)
            check(bindings.setdefault(sym, dest) == dest and
                  len(set(bindings.values())) == len(bindings), 'non-bijective binding')
            if 'data' in r:
                check(r['kind'] == 2 and body[off-3:off] in
                      (b'\x48\x8d\x35', b'\x48\x8d\x05', b'\x48\x8d\x15'), 'key LEA')
                literal = bytes.fromhex(r['data'])
                check(literal and node[dest:dest+len(literal)] == literal, 'key literal')
            else:
                check(r['kind'] == 4, 'expected PLT32')
                if body[off-1] == 0xe8 and dest == dispatch.CALLS['key']:
                    role, expected = 'key', dispatch.CALLS['key']
                else:
                    check(body[off-1] == 0xe9, 'leaf opcode')
                    role, expected = leaf, LEAVES[leaf]
                check(f'_ZN2tx{len(role)}{role}17h' in sym and dest == expected, 'wrong callee')
                roles.add(role)
        check(roles == {'key', leaf}, 'missing edge')
        diffs = [i for i, (a, b) in enumerate(zip(body, target)) if a != b]
        check(covered.issuperset(diffs), f'{name} non-relocation diffs {set(diffs)-covered}')
        records.append(dict(name=name, variant=name, start=start, end=end, callers=callers,
                            target_sha256=digest(target), source_body_sha256=digest(body),
                            source_offset=len(bodies), raw_equal=len(body)-len(diffs),
                            raw_diff_offsets=diffs, non_reloc_diffs=0, relocations=relocs))
        bodies.extend(body)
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
        print(r['name'], hex(r['start']), r['end']-r['start'], 'bytes, raw equal',
              r['raw_equal'], 'relocations', len(r['relocations']), 'non-reloc diffs 0')
    print('distinct destinations', len(report['bindings']))
    for old, new, reason in [('filter(v, s)', 'hash(v.first_chunk().unwrap(), s)', 'non-bijective binding'),
                             ('"logsBloom"', '"logsBroom"', 'key literal')]:
        check(old in src, 'missing control')
        try:
            variant = src.replace(old, new)
            compare(node, build(variant))
        except ValueError as exc:
            check(str(exc) == reason, str(exc))
            print('rejected', new, reason)
        else:
            raise ValueError('control passed')
    check(report == json.loads((HERE / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_224_0234), 'records changed')
    check(bodies == (HERE / 'bodies.bin').read_bytes(), 'object bytes changed')
    print('rebuild matches records and unmodified object bodies')


if __name__ == '__main__':
    main()
