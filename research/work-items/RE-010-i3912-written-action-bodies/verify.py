#!/usr/bin/env python3
"""The body that node #115 writes for each action, and what it reads back, by instruction emulation of the pinned file.

Every input is a named MessagePack action. With a zero selector byte it goes to the body reader 0x38d96c0. The Action
goes to the body writer 0x36c5720 and to the named serializer 0x2bce570, and the written body goes to the reader again,
which must give an Action with the same named form. No captured program is started.

    verify.py              run the inputs of vectors.tsv again and compare
    verify.py --collect    take the inputs from the corpora of other packets and replace vectors.tsv
"""
import collections
import hashlib
import importlib.util
import pathlib
import re
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
PACKETS = HERE.parent
spec = importlib.util.spec_from_file_location('body_forms', PACKETS / 'RE-010-i3912-signed-action-body-forms/verify.py')
V = importlib.util.module_from_spec(spec)
spec.loader.exec_module(V)
X, BASE, need = V.X, V.BASE, V.need

WRITER, MEMCMP, CPU = 0x36C5720, 0x64DFB50, 0x6500098
READ, PER_NAME, LONGEST = X.STACK_TOP - 0x9000, 9, 3000
HEAD = 'action\tsource\tinput\ttag\twritten\tnamed'


def memcmp(m):
    n = m.regs[X.RDX]
    a, b = (m.memory.bytes_at(m.regs[r], n) if n else b'' for r in (X.RDI, X.RSI))
    m.regs[X.RAX] = 0 if a == b else (1 if a > b else -1) & X.MASK[8]


def named(m, action):
    mem = m.memory
    mem.put_bytes(V.VEC, struct.pack('<3Q', 0, 1, 0))
    mem.put_bytes(V.SER, struct.pack('<Q4B', V.VEC, 0, 4, 0, 1))   # depth 1024, binary data, named fields
    m.run(V.NAMED, {X.RDI: V.RET, X.RSI: action, X.RDX: V.SER})
    need(mem.read(V.RET, 8) == BASE.OK, 'serializer result')
    _, p, n = struct.unpack('<3Q', mem.bytes_at(V.VEC, 24))
    return mem.bytes_at(p, n)


def run(img, action):
    """(tag, written, named) for one named action."""
    m, _ = BASE.machine(img)
    m.step_limit = 8_000_000
    mem = m.memory
    for slot, fake, hook in ((V.BCMP, 0xFEED1000, V.bcmp), (MEMCMP, 0xFEED1008, memcmp)):
        mem.statics[slot] = fake
        m.slots[fake] = m.calls[fake] = hook
    mem.statics[CPU] = 1   # initialized CPU feature cache without the vector paths
    mem.put_bytes(V.SRC, b'\0' + action)
    m.run(V.SELECT, {X.RDI: V.OUT, X.RSI: V.SRC, X.RDX: len(action) + 1, X.RCX: 1})
    if mem.read(V.OUT, 8) == V.ERR:
        return mem.read(V.OUT + 0x10, 2), b'', b''
    m.run(WRITER, {X.RDI: V.RET, X.RSI: V.OUT})
    words = struct.unpack('<4Q', mem.bytes_at(V.RET, 32))
    need(words[0] & 0xFFFF == V.OK, 'writer result %#x' % words[0])
    written = mem.bytes_at(words[2], words[3])
    form = named(m, V.OUT)
    m.run(V.SELECT, {X.RDI: READ, X.RSI: words[2], X.RDX: words[3], X.RCX: 1})
    need(mem.read(READ, 8) != V.ERR, 'written body refused: %#x' % mem.read(READ + 0x10, 2))
    need(named(m, READ) == form, 'written body reads back as another action')
    return V.OK, written, form


def collect():
    """Named actions of the other packets, a spread of lengths for each name."""
    found = collections.defaultdict(dict)
    for path in sorted(PACKETS.glob('RE-0*/*.tsv')):
        if path.parent.name in (HERE.name, 'RE-010-i3912-signed-action-body-forms'):
            continue
        text = path.read_text(errors='ignore')
        for m in re.finditer(r'(?:^|[\t\n, ])(8[1-9a-f]a474797065([abd][0-9a-f])([0-9a-f]+))(?=[\t\n, ]|$)', text):
            if len(m[1]) % 2 or len(m[1]) > 2 * LONGEST:
                continue
            data = bytes.fromhex(m[1])
            at, size = (8, data[7]) if data[6] == 0xD9 else (7, data[6] & 31)
            found[data[at:at + size].decode()].setdefault(data, path.parent.name)
    for name in sorted(found):
        every = sorted(found[name], key=lambda b: (len(b), b))
        if name not in ('order', 'updateLeverage', 'batchModify') and len(every) > PER_NAME:
            every = [every[i * (len(every) - 1) // (PER_NAME - 1)] for i in range(PER_NAME)]
        yield from ((name, found[name][b], b) for b in every)


def main():
    img = X.load_image()
    need(hashlib.sha256(img.blob).hexdigest() == V.TARGET, 'target digest')
    path = HERE / 'vectors.tsv'
    if '--collect' in sys.argv[1:]:
        inputs = list(collect())
    else:
        rows = [r.split('\t') for r in path.read_text().splitlines()[1:]]
        inputs = [(r[0], r[1], bytes.fromhex(r[2])) for r in rows]
    lines, forms, refused, skipped = [HEAD], collections.Counter(), [], collections.Counter()
    for name, source, data in inputs:
        try:
            tag, written, form = run(img, data)
        except (X.EvidenceError, BASE.Fail, X.Halt) as error:
            need('--collect' in sys.argv[1:], '%s: %s' % (name, error))
            skipped['%s: %s' % (name, error)] += 1
            continue
        if tag == V.OK:
            forms[written[0]] += 1
        else:
            refused.append(name)
        lines.append('\t'.join((name, source, data.hex(), '%#x' % tag, written.hex(), '=' if form == data else form.hex())))
    text = '\n'.join(lines) + '\n'
    if '--collect' in sys.argv[1:]:
        path.write_text(text)
        for k, n in skipped.items():
            print('left out %d: %s' % (n, k[:150]))
    need(path.read_text() == text, 'vectors.tsv differs')
    names = {r.split('\t')[0] for r in lines[1:] if '\t0x1a2\t' in r}
    print('%d actions, %d names accepted; written forms %s' % (len(lines) - 1, len(names), dict(sorted(forms.items()))))
    print('refused: %s' % dict(collections.Counter(refused)))


if __name__ == '__main__':
    main()
