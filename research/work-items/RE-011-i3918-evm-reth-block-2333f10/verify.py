"""Compare the Reth115 stream block and verify its enclosing variant call."""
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

START, END = 0x2333f10, 0x2334200
CALLS = dict(map=0x25e7670, array=0x25e7940, key=0x25e8750, hash=0x298c640,
             details=0x22daf00, start=0x226ab90, txs=0x2209d10, ommers=0x225fa60,
             none=0x226a420, some=0x2270560)


def _strict_object_pairs_216_2234(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def compare(node, obj):
    ends = {r['start']: r['end'] for r in dispatch.eh_frame_records(node)[1]}
    check(ends[START] == END and ends[0x22eb000] == 0x22eb0fd, 'FDE extent')
    check(ends[CALLS['details']] == 0x22db3a6, 'header extent')
    for call, dest in [(0x22eb03e, CALLS['map']), (0x22eb060, CALLS['key']),
                       (0x22eb074, START)]:
        check(node[call-4096] == 0xe8 and dispatch.dest(node, call-4095, 4096) == dest,
              'enclosing call')
    lea = 0x22eb051-4096
    key = dispatch.dest(node, lea+3, 4096)
    check(node[lea:lea+3] == bytes.fromhex('488d35') and
          node[lea+7:lea+12] == bytes.fromhex('ba07000000') and
          node[key:key+7] == b'Reth115', 'variant key')
    body, relocs = fields.extract(obj, 'block')
    bindings = {}
    row = dispatch.qualify(node, START, END, body, relocs, bindings, CALLS)
    check(set(CALLS.values()) <= set(bindings.values()) and len(bindings) == 18,
          'expected ten code and eight data destinations')
    row.update(name='block', variant='Reth115', call=0x22eb074, key_va=key, source_offset=0)
    return dict(node_sha256=SHA, bindings=bindings, records=[row]), body


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--rebuild', action='store_true', required=True)
    parser.parse_args()
    node = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    check(digest(node) == SHA, 'node digest')
    print('node115', SHA)
    (ROOT / 'work').mkdir(exist_ok=True)
    src = (HERE / 'tx.rs').read_text()
    report, body = compare(node, build(src))
    row, = report['records']
    print(hex(START), len(body), 'bytes, raw equal', row['raw_equal'],
          'relocations', len(row['relocations']), 'non-reloc diffs 0')
    print('distinct destinations', len(report['bindings']))
    for old, new, reason in [
            ('"BlockBodyWire", 3', '"BlockBodyWire", 4', 'non-relocation difference'),
            ('"hash"', '"Hash"', 'key literal'),
            ('"Withdrawals"', '"withdrawaLs"', 'key literal'),
            ('&b.transactions, txs', '&b.transactions, ommers', 'wrong callee')]:
        check(old in src, 'missing control')
        candidate, relocs = fields.extract(build(src.replace(old, new)), 'block')
        try:
            dispatch.qualify(node, START, END, candidate, relocs, {}, CALLS)
        except ValueError as exc:
            check(str(exc) == reason, str(exc))
            print('rejected', new, reason)
        else:
            raise ValueError('control passed')
    check(report == json.loads((HERE / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_216_2234), 'records changed')
    check(body == (HERE / 'bodies.bin').read_bytes(), 'object bytes changed')
    print('rebuild matches records and unmodified object body')


if __name__ == '__main__':
    main()
