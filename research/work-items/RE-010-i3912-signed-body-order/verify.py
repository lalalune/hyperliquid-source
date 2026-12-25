#!/usr/bin/env python3
"""How node #115 orders the maps and sets of an action body that another client wrote unsorted.

RE-010-i3912-written-action-bodies/order.tsv names 17 arrays that the body reader 0x38d96c0 sorts. For each of them,
actions with the elements reversed, rotated, repeated and replaced by chosen keys, and one MultiSig around such an action, go through the reader and the named
serializer 0x2bce570 by instruction emulation of the pinned file. No captured program is started.

    verify.py              run the inputs of vectors.tsv again and compare
    verify.py --collect    build the inputs and replace vectors.tsv
"""
import hashlib
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-010-i3912-written-action-bodies'))
import order  # noqa: E402

W, read, write = order.W, order.read, order.write
HEAD = 'action\tpath\tchange\tinput\ttag\tnamed'
BASES = 2


def text(value):
    b = value[1]
    if value[0] != 'raw' or not (0xA0 <= b[0] < 0xC0 or b[0] == 0xD9):
        return None
    return b[2 if b[0] == 0xD9 else 1:].decode()


def pack(value):
    if isinstance(value, str):
        b = value.encode()
        return 'raw', (bytes([0xA0 | len(b)]) if len(b) < 32 else bytes([0xD9, len(b)])) + b
    for limit, tag, width in ((0x80, None, 1), (0x100, 0xCC, 1), (0x10000, 0xCD, 2), (1 << 32, 0xCE, 4)):
        if value < limit:
            return 'raw', (b'' if tag is None else bytes([tag])) + value.to_bytes(width, 'big')


def keys(sample):
    """Other keys of the kind of one sample, in an order that no plausible rule gives."""
    s = text(sample)
    if s is None:
        return [70000, 5, 256, 127, 255, 128, 0]
    if s.startswith('0x'):
        n = len(s) - 2
        return ['0x' + p.ljust(n, f) for p, f in (('ff', '0'), ('0f', 'f'), ('10', '0'), ('0f', '0'))]
    if s.count('-0x') == 2:
        a, b, c = ('0x' + d * 40 for d in '1a9')
        rows = ((10, a, a), (9, b, b), (100, a, a), (9, a, c), (9, b, a), (9, a, a), (2**64 - 1, a, a), (2**63, a, a))
        return ['%d-%s-%s' % r for r in rows]
    return ['kw2', 'b', 'kw10', 'a', 'B', '\u00e9', 'ab', '_', '1', '~', 'a-b', 'A']


def main():
    img, rows, picked = W.X.load_image(), [HEAD], {}
    need, ok = W.need, W.V.OK
    need(hashlib.sha256(img.blob).hexdigest() == W.V.TARGET, 'target digest')
    kinds = {tuple(r.split('\t')[:2]): r.split('\t')[2] for r in (W.HERE / 'order.tsv').read_text().splitlines()[1:]}
    file = HERE / 'vectors.tsv'

    def add(name, path, change, data):
        tag, _, form = W.run(img, data)
        rows.append('\t'.join((name, path, change, data.hex(), '%#x' % tag, form.hex() or '-')))
        return tag, form

    if '--collect' not in sys.argv[1:]:
        for row in file.read_text().splitlines()[1:]:
            name, path, change, data = row.split('\t')[:4]
            add(name, path, change, bytes.fromhex(data))
    else:
        # One MultiSig that is already in the signed form, with a place for the action.
        line = next(r for r in (W.HERE / 'vectors.tsv').read_text().splitlines() if r.startswith('multiSig\t') and r.endswith('\t='))
        outer, _ = read(bytes.fromhex(line.split('\t')[2]), 0)
        payload = outer[1][[text(k) for k in outer[1][::2]].index('payload') * 2 + 1][1]
        at = [text(k) for k in payload[::2]].index('action') * 2 + 1
        for line in (W.HERE / 'vectors.tsv').read_text().splitlines()[1:]:
            name, _, data, tag, _, form = line.split('\t')
            if tag != hex(ok):
                continue
            value, _ = read(bytes.fromhex(data if form == '=' else form), 0)
            for path, body in order.arrays(value):
                kind = kinds.get((name, path))
                if kind not in ('map', 'set') or len(body) < 2 or picked.get((name, path), 0) == BASES:
                    continue
                picked[name, path] = picked.get((name, path), 0) + 1
                keep = body[:]

                def element(key, i):
                    return key if kind == 'set' else ('array', [key] + keep[i % len(keep)][1][1:])
                sample = keep[0] if kind == 'set' else keep[0][1][0]
                own = []
                for key in map(pack, keys(sample)):   # keys that the reader takes on their own
                    body[:] = [element(key, 0)]
                    if W.run(img, write(value))[0] == ok:
                        own.append(key)
                need(len(own) > 2, 'too few keys at ' + path)
                chosen = [element(k, i) for i, k in enumerate(own)]
                for change, items in (('reversed', keep[::-1]), ('rotated', keep[1:] + keep[:1]), ('repeated', keep + keep[:1]),
                                      ('keys', chosen), ('keys reversed', chosen[::-1]), ('keys repeated', chosen + chosen[1:2])):
                    body[:] = items
                    add(name, path, change, write(value))
                # The same array inside the action of a MultiSig.
                body[:] = chosen[::-1]
                payload[at] = value
                add('multiSig', name + ':' + path, 'keys reversed', write(outer))
                body[:] = keep
        file.write_text('\n'.join(rows) + '\n')
    need(file.read_text() == '\n'.join(rows) + '\n', 'vectors.tsv differs')
    tags = [r.split('\t')[4] for r in rows[1:]]
    paths = {tuple(r.split('\t')[:2]) for r in rows[1:] if not r.startswith('multiSig\t')}
    print('%d inputs at %d of %d sorted arrays: %d accepted, %d refused with %s' % (
        len(tags), len(paths), sum(k != 'list' for k in kinds.values()), tags.count(hex(ok)), len(tags) - tags.count(hex(ok)),
        ', '.join(sorted(set(tags) - {hex(ok)}))))


if __name__ == '__main__':
    main()
