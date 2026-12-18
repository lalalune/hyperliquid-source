#!/usr/bin/env python3
"""For every saved window: which function each direct or GOT call reaches in #115, next to the callee of the rebuilt body.

callees.py OBJDIR    needs the harness objects for the callee names
"""
import collections, json, struct, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-008-alt-state-decoders'))
import census as C  # noqa: E402

t = C.Target()
label = {w['start']: w['label'] for w in C.byte_progress.load_registry(C.ROOT)['windows'] if w.get('target') == 'node115'}
doc = json.loads((HERE / 'census.json').read_text())
fresh = C.candidates(t, sys.argv[1], doc['crate'])
pairs = collections.defaultdict(collections.Counter)
for w in doc['windows']:
    a = w['start']
    obj, fn = next((o, f) for o, f in fresh[a] if C.demangle([f[0]])[0][:400] == w['symbol'])
    for off, kind, sym, addend in fn[2]:
        dest = a + off + 4 + struct.unpack('<i', t.read(a + off, 4))[0] - 4 - addend
        if kind in C.GOT:
            dest = t.rel.get(dest)
        if dest in t.fde:
            pairs[C.demangle([sym.name])[0][:150] or 'local'][dest] += 1
for name in sorted(pairs):
    print(name)
    for dest, n in sorted(pairs[name].items()):
        print(f'    {dest:#x} {t.fde[dest] - dest} B x{n}  {label.get(dest, "not registered")[:130]}')
