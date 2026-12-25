#!/usr/bin/env python3
"""Shared census checker (RE-008-alt-state-decoders/census.py) for the readers of this packet.

replay.py --write DEPS       select windows, write bodies.bin and census.json
replay.py --register         add the windows to the sharded registry
replay.py --verify [DEPS]    recheck the packet, optionally against fresh objects
replay.py --control DEPS     count how many windows another build reproduces

One reader reads the hash seeds through a thread-local offset. The object loads it from the GOT (R_X86_64_GOTTPOFF)
and the linker replaced that load by the constant; tools/byte_progress.py checks this rewrite by name.
"""
import importlib.util
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'tools/byte_progress.py').is_file())
SPEC = importlib.util.spec_from_file_location('state_census', ROOT / 'research/work-items/RE-008-alt-state-decoders/census.py')
census = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(census)
census.HERE = HERE
PLAN = json.loads((HERE / 'plan.json').read_text())
WANTED = [int(a, 16) for a in PLAN['wanted']]
TLS, KINDS = 22, census.PC + census.GOT
OPERANDS, ROWS, EXPECTING = census.operand_check, census.rows_for, census.expecting


def expecting(t, at):
    """Also resolve a plain `&str` constant: `invalid_length(n, &"struct X with N elements")` names the record there."""
    text, size = t.rel.get(at), int.from_bytes(t.read(at + 8, 8), 'little')
    if text is not None and text not in t.fde and 0 < size < 200 and t.read(text, size).isascii():
        return [t.read(text, size)]
    return EXPECTING(t, at)


def rows_for(fn):
    return [{**r, 'relaxation': 'gottpoff-ie-le'} if r['type'] == TLS else r for r in ROWS(fn)]


def candidates(t, objdir, crate):
    """Every (function, wanted start) pair that is equal outside the recorded fields."""
    seen = {}
    for path in census.objects(objdir, crate):
        obj = census.Obj(path)
        for fn in obj.funcs:
            starts = [a for a in WANTED if t.fde[a] - a == len(fn[1])]
            if starts and all(k in KINDS + (TLS,) for _, k, _, _ in fn[2]):
                for a in starts:
                    try:
                        same = census.byte_progress.compare(fn[1], t.read(a, len(fn[1])), rows_for(fn))['relocation_qualified']
                    except ValueError:
                        same = False
                    if same:
                        seen.setdefault(a, []).append((obj, fn))
    return seen


def operand_check(t, obj, fn, start):
    """The shared check, and for a thread-local field: a negative offset that a registered std helper also uses."""
    name, body, rel, isec, ioff = fn
    counts, bad, text = OPERANDS(t, obj, (name, body, [r for r in rel if r[1] != TLS], isec, ioff), start)
    for off, kind, sym, _ in rel:
        if kind == TLS:
            value = struct.unpack('<i', t.read(start + off, 4))[0]
            counts['thread-local'] += 1
            if value != -0x450 or 'RandomState' not in sym.name:   # KEYS of RandomState::new
                bad.append((off, 'thread-local'))
    return counts, bad, text


census.expecting, census.rows_for, census.candidates, census.operand_check = expecting, rows_for, candidates, operand_check


def main(argv):
    mode, dirs = argv[0], argv[1:]
    if mode == '--write':
        census.write(dirs[0])
    elif mode == '--register':
        census.register()
    elif mode == '--verify':
        doc = census.verify(dirs[0] if dirs else None)
        assert [w['start'] for w in doc['windows']] == WANTED
        print('verified', doc['windows_total'], 'windows', doc['bytes_total'], 'bytes', doc['raw_equal_bytes'], 'raw-equal',
              'against fresh objects' if dirs else 'from the saved packet')
    elif mode == '--control':
        t = census.Target()
        hit = sorted(candidates(t, dirs[0], PLAN['crate']))
        print('control reproduces', len(hit), 'of', len(WANTED), 'windows:', *map(hex, hit))
    else:
        raise SystemExit(__doc__)


if __name__ == '__main__':
    main(sys.argv[1:] or [''])
