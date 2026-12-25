#!/usr/bin/env python3
"""Replay the entire placement using a fresh, independently extracted compiler graph."""
from pathlib import Path
import sys

from image import check, sha
from predict import HERE, OBJECTS, files, load, predict


def main(source):
    digest = sha(source.read_bytes())
    print('new compiler extraction', digest)
    # Do the whole resolution with the new section IDs, local symbols and
    # call edges before comparing with the archived placements.
    _, bodies, blocks, trace = predict(source, digest)
    replay = files(bodies, blocks, trace)
    print('new prediction', sha(replay['prediction.json']))
    for name in ('placed.bin', 'unwind.bin'):
        check(replay[name] == (HERE/name).read_bytes(), 'placement changed ' + name)
        print('exact', name, len(replay[name]), sha(replay[name]))
    old = load(HERE/'objects.json', OBJECTS)
    new = load(source, digest)
    for va, key in old['roots'].items():
        k = new['roots'][va]
        a, b = old['functions'][key], new['functions'][k]
        check(a['text'] == b['text'] and a['table'] == b['table'], 'body or LSDA changed')
        for left, right in zip(a['fields'], b['fields'], strict=True):
            for prop in ('kind', 'offset', 'addend'):
                check(left[prop] == right[prop], 'compiler field changed')
            if 'section' not in left:
                check(left['symbol'] == right['symbol'], 'import changed')
            elif left['section'] in old['functions']:
                check(old['functions'][left['section']]['text'] ==
                      new['functions'][right['section']]['text'], 'callee changed')
            else:
                first = old['constants'][left['section']].copy()
                second = new['constants'][right['section']].copy()
                if 'file' in first:
                    for value in (first, second):
                        value['file'] = value['file'].split('/library/', 1)[1]
                check(first == second, 'constant changed')
        print(va, key, '->', k, 'same symbol', a['symbol'] == b['symbol'],
              'new FDE padding adjustment', trace['unwind'][va]['padding_delta'])


if __name__ == '__main__':
    main(Path(sys.argv[1]))
