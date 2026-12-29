#!/usr/bin/env python3
"""Shared census checker (RE-008-alt-state-decoders/census.py) over the union of several build configurations.

replay.py --write DEPS...          select windows, write bodies.bin and census.json
replay.py --register               add the windows to the sharded registry
replay.py --verify [DEPS...]       recheck the packet, optionally against fresh objects
replay.py --control DEPS...        negative control: count how many windows an unrelated or older build reproduces
"""
import collections, importlib.util, json, sys, types
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'tools/byte_progress.py').is_file())
SPEC = importlib.util.spec_from_file_location('state_census', ROOT / 'research/work-items/RE-008-alt-state-decoders/census.py')
census = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(census)
census.HERE = HERE
ONE = census.objects
EXPECTING = census.expecting


def expecting(t, at):
    """Also resolve a plain `&str` constant: `invalid_length(n, &"struct X with N elements")` names the record there."""
    text = t.rel.get(at)
    size = int.from_bytes(t.read(at + 8, 8), 'little')
    if text is not None and text not in t.fde and 0 < size < 200:
        s = t.read(text, size)
        if s.isascii():
            return [s]
    return EXPECTING(t, at)


census.expecting = expecting


CANDIDATES, CHECK, CHECKED, KEPT, NAMES = census.candidates, census.operand_check, {}, {}, {}


def light(fn):
    """The same function row with plain symbol names, so that the parsed object can be released."""
    name, body, rel = fn[:3]
    return name, body, [(o, k, NAMES.setdefault(s.name, types.SimpleNamespace(name=s.name)), a) for o, k, s, a in rel]


def candidates(t, dirs, crate):
    """Candidates of all builds, one object at a time: the operands are checked before the object is released."""
    out, wanted = {}, collections.defaultdict(list)
    for a in WANTED(t):                          # only extents this packet can select or has selected
        wanted[t.fde[a] - a].append(a)
    t.bylen = wanted
    LENGTHS.clear()
    LENGTHS.update(wanted)
    for path in (p for d in dirs for p in ONE(d, crate)):
        census.objects = lambda *_: [path]
        for a, rows in CANDIDATES(t, None, crate).items():
            for obj, fn in rows:
                result = CHECK(t, obj, fn, a)
                fn = light(fn)
                KEPT[id(fn)] = fn
                CHECKED[id(fn), a] = result
                out.setdefault(a, []).append((None, fn))
    return out


def open_starts(t):
    elsewhere = {int(a, 16) for a in json.loads((HERE / 'plan.json').read_text(encoding="utf-8"))['elsewhere']}
    hit = census.occupied()
    return [a for a in t.starts if a not in elsewhere and not hit(a, t.fde[a])]


def saved_starts(t):
    return [w['start'] for w in json.loads((HERE / 'census.json').read_text(encoding="utf-8"))['windows']]


class Obj(census.Obj):
    """Skip functions of a length that no wanted extent has."""

    def __init__(self, path):
        super().__init__(path)
        self.funcs = [f for f in self.funcs if len(f[1]) in LENGTHS]


WANTED, LENGTHS = saved_starts, set()
census.Obj = Obj
census.candidates = candidates
census.operand_check = lambda t, obj, fn, a: CHECKED[id(fn), a]


def shape(doc):
    """Extents never overlap and every body is taken from one compiled function of the same length."""
    last = 0
    for w in doc['windows']:
        assert w['start'] >= last
        last = w['end']
        assert w['end'] - w['start'] >= census.MIN_BYTES
    return collections.Counter(w['component'] for w in doc['windows'])


def main(argv):
    global WANTED
    mode, dirs = argv[0], argv[1:]
    if mode == '--write':
        WANTED = open_starts
        census.write(dirs)
    elif mode == '--register':
        census.register()
    elif mode == '--verify':
        doc = census.verify(dirs or None)
        print('components', dict(sorted(shape(doc).items())))
        print('verified', doc['windows_total'], 'windows', doc['bytes_total'], 'bytes', doc['raw_equal_bytes'], 'raw-equal',
              'against fresh objects' if dirs else 'from the saved packet')
    elif mode == '--control':
        t = census.Target()
        doc = json.loads((HERE / 'census.json').read_text(encoding="utf-8"))
        got = candidates(t, dirs, doc['crate'])
        hit = [w for w in doc['windows'] if w['start'] in got]
        print('control reproduces', len(hit), 'of', doc['windows_total'], 'windows,', sum(w['end'] - w['start'] for w in hit), 'bytes')
    else:
        raise SystemExit(__doc__)


if __name__ == '__main__':
    main(sys.argv[1:] or [''])
