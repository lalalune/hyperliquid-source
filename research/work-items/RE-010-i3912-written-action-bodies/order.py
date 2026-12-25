#!/usr/bin/env python3
"""Which arrays inside an action body does node #115 sort or deduplicate when it reads them?

For the first accepted input of vectors.tsv with two or more different elements at a path, the array is given reversed and
then with its first element repeated at the end. A map sorts by key and refuses the repeated key. A set sorts and drops
the repeated element. A list keeps both changes. Arrays that are tuples refuse or reinterpret the change and are left out.

    order.py            compare with order.tsv
    order.py --write    replace order.tsv
"""
import struct
import sys

import verify as W

X = W.X


def read(b, i):
    """One MessagePack value as ('raw', bytes), ('array', items) or ('map', keys and values), and the next offset."""
    t = b[i]

    def items(n, at, out):
        for _ in range(n):
            value, at = read(b, at)
            out.append(value)
        return out, at
    if 0x80 <= t < 0xA0 or t in (0xDC, 0xDE):
        kind = 'map' if t < 0x90 or t == 0xDE else 'array'
        n, at = (t & 15, i + 1) if t < 0xA0 else (int.from_bytes(b[i + 1:i + 3], 'big'), i + 3)
        out, at = items(n * (2 if kind == 'map' else 1), at, [])
        return (kind, out), at
    if 0xA0 <= t < 0xC0:
        end = i + 1 + (t & 31)
    elif t in (0xC4, 0xD9):
        end = i + 2 + b[i + 1]
    elif t in (0xC5, 0xDA):
        end = i + 3 + int.from_bytes(b[i + 1:i + 3], 'big')
    elif 0xCC <= t <= 0xD3:
        end = i + 1 + (1 << (t - 0xCC & 3))
    elif t in (0xCA, 0xCB):
        end = i + 1 + (4 << (t - 0xCA))
    else:
        end = i + 1
    return ('raw', b[i:end]), end


def write(value):
    kind, body = value
    if kind == 'raw':
        return body
    n = len(body) // (2 if kind == 'map' else 1)
    short, wide = (0x80, 0xDE) if kind == 'map' else (0x90, 0xDC)
    return (bytes([short | n]) if n < 16 else bytes([wide]) + struct.pack('>H', n)) + b''.join(map(write, body))


def arrays(value, path=''):
    kind, body = value
    if kind == 'array':
        yield path, body
        for x in body:
            yield from arrays(x, path + '[]')
    elif kind == 'map':
        for k, x in zip(body[::2], body[1::2]):
            text = k[1][1 if k[1][0] < 0xC0 else 2:].decode()
            yield from arrays(x, path + '.' + text if path else text)


def main():
    img, seen, lines = X.load_image(), {}, ['action\tpath\tkind']
    for line in (W.HERE / 'vectors.tsv').read_text().splitlines()[1:]:
        name, _, data, tag, _, form = line.split('\t')
        if tag != '0x1a2':
            continue
        value, _ = read(bytes.fromhex(data if form == '=' else form), 0)
        for path, body in arrays(value):
            keep = body[:]
            if (name, path) in seen or not 2 <= len(body) <= 17 or len({write(x) for x in body}) < 2:
                continue
            base = W.run(img, write(value))[2]
            body[:] = keep[::-1]
            back = W.run(img, write(value))
            body[:] = keep + keep[:1]
            more = W.run(img, write(value))
            body[:] = keep
            sorts = back[0] == W.V.OK and back[2] == base
            kind = {(True, 0xC0): 'map', (True, W.V.OK): 'set', (False, W.V.OK): 'list'}.get((sorts, more[0]))
            if kind == 'set' and more[2] != base or kind == 'list' and len(more[2]) <= len(base):
                kind = None
            seen[name, path] = kind
            if kind:
                lines.append('\t'.join((name, path, kind)))
    text = '\n'.join(lines) + '\n'
    file = W.HERE / 'order.tsv'
    if '--write' in sys.argv[1:]:
        file.write_text(text)
    W.need(file.read_text() == text, 'order.tsv differs')
    kinds = [r.rsplit('\t', 1)[1] for r in lines[1:]]
    print(', '.join('%d %ss' % (kinds.count(k), k) for k in ('map', 'set', 'list')))


if __name__ == '__main__':
    main()
