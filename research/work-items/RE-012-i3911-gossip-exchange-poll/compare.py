#!/usr/bin/env python3
"""Compare the gossip RPC exchange poll and its drops with node #115 (static only).

Usage: python3 -B compare.py BUILD BUILD [--write] [--register]
Each BUILD is a target directory made by build.sh. The object reader, unwind reader and callee table
come from RE-012-i3911-exchange-future-drops/compare.py, the placement check from
RE-012-node115-tcp-write-polls/replay.py. Nothing is linked or run.
"""
import argparse
import importlib.util
import json
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location('drops', HERE.parent / 'RE-012-i3911-exchange-future-drops/compare.py')
drops = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(drops)
tcp = drops.tcp
DROP, END = drops.DROP, drops.END
drops.HERE = HERE
drops.FUNCS = FUNCS = [
    dict(key='exchange-poll', start=0x2b69d20, size=4479, label='Timed gossip RPC exchange poll', dependency=None,
         symbol=r'^_ZN87_\$LT\$tokio\.\.time\.\.timeout\.\.Timeout\$LT\$T\$GT\$\$u20\$as\$u20\$core\.\.future\.\.future'
                r'\.\.Future\$GT\$4poll17h[0-9a-f]{16}E(\.llvm\.\d+)?$'),
    dict(key='exchange', start=0x2a9d0a0, size=455, label='Gossip RPC exchange future drop', dependency=None,
         symbol=DROP + r'user\.\.gossip_rpc_client\.\.exchange\.\.' + END),
    dict(key='connect-retry', start=0x2aaece0, size=288, label='Gossip RPC connect retry future drop', dependency=None,
         symbol=DROP + r'up\.\.async_sleep_retry\.\.AsyncSleepRetry.*' + END),
    dict(key='read-bytes', start=0x5b26c40, size=365, label='TCP frame read future drop', dependency=None,
         symbol=DROP + r'up\.\.tcp\.\.FrameRead\.\.read_bytes\.\.' + END),
]


def fields(relocs):
    """Bytes the linker may change: each relocation field and the opcode of a relaxed TLS load."""
    return {o + i for o, k, *_ in relocs for i in range(-3 if k == tcp.GOTTPOFF else 0, 4)}


def differs(body, target, relocs):
    mask = fields(relocs)
    return [i for i in range(len(target)) if i not in mask and body[i] != target[i]]


drops.differs = differs


def measure(image, directory):
    builds, sizes, defined = drops.compiled(directory)
    text, frame = image['text'], image['elf'].index('.eh_frame')
    data, at = image['elf'].blob(frame), image['elf'].sections[frame][3]
    blob, records, wrong = b'', [], {}
    for f in FUNCS:
        off = text[4] + f['start'] - text[3]
        target = image['elf'].data[off:off + f['size']]
        good = [b for b in builds[f['key']] if not differs(b['body'], target, b['relocs'])]
        wrong[f['key']] = sorted(len(differs(b['body'], target, b['relocs'])) for b in builds[f['key']] if b not in good)
        one, = good
        _, rows = tcp.target_body(image, dict(f, body=tcp.sha(target)))
        assert rows == one['rows'], f['key']
        cfi = drops.unwind(data, lambda p: at + p + 8 + struct.unpack_from('<i', data, p + 8)[0] == f['start'])
        assert cfi == one['cfi'], f['key']
        placed, bindings, stats = tcp.place(f, image, target, one)
        assert placed == target
        masked = fields(one['relocs'])
        for i in set(range(f['size'])) - masked:
            bad = bytearray(one['body'])
            bad[i] ^= 1
            assert differs(bad, target, one['relocs']) == [i]
        records.append(dict(
            function=f['key'], component='transport', start=f['start'], end=f['start'] + f['size'],
            symbol=one['name'], source_offset=len(blob), target_body_sha256=tcp.sha(target),
            source_body_sha256=tcp.sha(one['body']), fixed_bytes=f['size'] - len(masked),
            raw_equal_bytes=stats['raw_equal'], call_sites=rows, cfa_program=cfi[0],
            relocations=[dict(offset=o, kind=k, addend=a, **({'relaxation': 'gottpoff-ie-le'} if k == tcp.GOTTPOFF else {}))
                         for o, k, _, a, _ in one['relocs']],
            bindings=bindings, callees=drops.callees(image, defined, bindings, one['home'])))
        blob += one['body']
    return blob, dict(target_sha256=tcp.SHA, records=records, sizes=sizes, other_same_size=wrong)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('builds', nargs=2)
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    image = tcp.target_image()
    blob, document = measure(image, args.builds[0])
    assert (blob, document) == measure(image, args.builds[1]), 'two builds'
    for name, data in (('rebuilt.bin', blob), ('records.json', (json.dumps(document, indent=1, sort_keys=True) + '\n').encode())):
        if args.write:
            (HERE / name).write_bytes(data)
        assert (HERE / name).read_bytes() == data, name
    if args.register:
        drops.register(document)
    print(HERE.name, tcp.SHA, 'two builds agree')
    for r in document['records']:
        print('%-13s %#x size %d fixed %d/%d raw %d fields %d referents %d call sites %d, CFA program equal; '
              'compiled sizes %s, other bodies of this size differ in %s fixed bytes' % (
                  r['function'], r['start'], r['end'] - r['start'], r['fixed_bytes'], r['fixed_bytes'], r['raw_equal_bytes'],
                  len(r['relocations']), len({(b['kind'], b['target']) for b in r['bindings']}), len(r['call_sites']),
                  document['sizes'][r['function']], document['other_same_size'][r['function']]))
        print('   callees, node size/model size/differing fixed bytes:', ', '.join(
            '%s %s' % (va, '%d/%d/%s' % (n, m, d) if m else '%d not built' % n) for va, (n, m, d) in r['callees'].items()))
    print('every fixed byte changed alone is rejected')


if __name__ == '__main__':
    main()
