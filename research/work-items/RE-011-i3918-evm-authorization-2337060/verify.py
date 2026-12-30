"""Rebuild both MessagePack authorization dispatchers from one unlinked object."""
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

# Call sites in the two authorization list writers. The stream version
# also calls the Vec specialization with a temporary writer on the stack.
STREAM = dict(map=0x25e7670, array=0x25e7940, key=0x25e8750, word=0x29fe6a0,
              address=0x298ac30, small=0x29fe9c0, uint=0x25e9c70, amount=0x233b370)
PACKED = dict(key=0x25e8bf0, word=0x29fe7f0, address=0x298c770, small=0x29feb10,
              uint=0x25e9f10, amount=0x233aff0, reserve=0x231e050)
CASES = (
    ('Write', 'auth', 0x2337060, 0x23372b4, STREAM, [0x2258124, 0x2258159, 0x225825d]),
    ('Vec', 'packed', 0x23372c0, 0x2337665, PACKED,
     [0x225828b, 0x2262944, 0x2262979, 0x2262a7d, 0x2262aab]),
)


def _strict_object_pairs_213_2104(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def compare(node, obj):
    ends = {r['start']: r['end'] for r in dispatch.eh_frame_records(node)[1]}
    check(ends[0x2258060] == 0x22583ac and ends[0x2262880] == 0x2262bcc, 'list extent')
    for call, adapter, writer, branch in ((0x2333e7b, 0x233bc40, 0x2258060, '0f84'),
                                  (0x2333aad, 0x2339e80, 0x2262880, '0f85')):
        check(node[call-4096] == 0xe8 and
              dispatch.dest(node, call-4095, 4096) == adapter, 'EIP-7702 field')
        jump = adapter + 4 - 4096
        check(node[jump:jump+2] == bytes.fromhex(branch) and
              dispatch.dest(node, jump+2, 4096) == writer, 'compact list branch')
    key_va = dispatch.dest(node, 0x233bc52-4096, 4096)
    check(node[key_va:key_va+17] == b'authorizationList', 'list key')
    records, bindings, bodies = [], {}, bytearray()
    for variant, name, start, end, calls, sites in CASES:
        check(ends[start] == end, 'FDE extent')
        for call in sites:
            check(node[call-4096] == 0xe8 and
                  dispatch.dest(node, call-4095, 4096) == start, 'list call')
        body, relocs = dispatch.extract(obj, name)
        row = dynamic.qualify(node, start, end, body, relocs, bindings, calls)
        check(set(calls.values()) <= set(bindings.values()), 'missing call')
        records.append(dict(row, name=name, variant=variant, callers=sites,
                            source_offset=len(bodies)))
        bodies.extend(body)
    check(len(bindings) == 21, 'expected 15 code and six key destinations')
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
            (0, 'header(s, 6)?', 'header(s, 5)?', 'non-relocation difference'),
            (0, '"yParity"', '"YParity"', 'key literal'),
            (1, 'name(s, "chainId")', 'name(s, "chainID")', 'non-relocation difference'),
            (1, 'amount(s, "s", &t.s)', 'amount(s, "s", &t.r)', 'extent'),
            (1, 'uint(s, v as u64)', 'uint(s, (v & 1) as u64)', 'extent')]:
        check(old in src, 'missing control')
        _, name, start, end, calls, _ = CASES[i]
        body, relocs = dispatch.extract(build(src.replace(old, new)), name)
        try:
            dynamic.qualify(node, start, end, body, relocs, {}, calls)
        except ValueError as exc:
            check(str(exc) == reason, str(exc))
            print('rejected', new, reason)
        else:
            raise ValueError('control passed')
    check(report == json.loads((HERE / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_213_2104), 'records changed')
    check(bodies == (HERE / 'bodies.bin').read_bytes(), 'object bytes changed')
    print('rebuild matches records and unmodified object bodies')


if __name__ == '__main__':
    main()
