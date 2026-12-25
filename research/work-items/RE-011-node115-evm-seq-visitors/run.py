#!/usr/bin/env python3
"""Select, register and recheck the EVM readers that the RE-011-alt-evm-decoders harness builds.

run.py --write DIR [DIR ...]          select uncovered windows from the post-ThinLTO objects of the harness builds
run.py --register                     add the saved windows to the registry
run.py --verify [--rebuild DIR ...]   recheck the saved packet, optionally against fresh objects
"""
import argparse
import importlib.util
import struct
from pathlib import Path

HERE = Path(__file__).resolve().parent
TOOL = HERE.parent / 'RE-008-alt-state-decoders/census.py'
spec = importlib.util.spec_from_file_location('evm_seq_census', TOOL)
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)
census.HERE = HERE
single, plain_check = census.candidates, census.operand_check
hit = census.occupied()


def borrowed_strings(t, obj, fn, start):
    """(offset, our text, target text) for every operand that is a &str constant: the expected-length messages."""
    out = []
    for off, kind, sym, addend in fn[2]:
        ref = obj.referent(sym, addend + 4) if kind in census.PC else None
        if ref is None or not obj.sections[ref[0]]['sh_flags'] & 1:
            continue
        inner = obj.relocs.get(ref[0], {}).get(ref[1])
        head = obj.bytes(ref[0])[ref[1]:ref[1] + 16]
        size = struct.unpack_from('<Q', head, 8)[0] if len(head) == 16 else 0
        if not inner or inner[0] != 1 or not 0 < size < 200:
            continue
        text = obj.referent(inner[1], inner[2])
        if text is None or obj.sections[text[0]]['sh_flags'] & 5:
            continue
        ours = obj.bytes(text[0])[text[1]:text[1] + size]
        dest = start + off + 4 + struct.unpack('<i', t.read(start + off, 4))[0]
        there = t.read(dest, 16)
        theirs = t.read(t.rel.get(dest, 0), struct.unpack_from('<Q', there, 8)[0]) if dest in t.rel and len(there) == 16 else b''
        out.append((off, ours, theirs))
    return out


def operand_check(t, obj, fn, start):
    """The shared check, plus equality of every borrowed string constant."""
    counts, bad, text = plain_check(t, obj, fn, start)
    for off, ours, theirs in borrowed_strings(t, obj, fn, start):
        counts['borrowed-string'] += 1
        if ours != theirs:
            bad.append((off, f'string {ours!r} against {theirs!r}'))
        else:
            text.append(theirs)
    return counts, bad, text


census.operand_check = operand_check
labels = {w['start']: w.get('label', '') for w in census.byte_progress.load_registry(census.ROOT)['windows']}


def attribution(symbol, plan, text):
    """First-party credit needs the record's own serde name in an error text or a helper's text."""
    for item in plan['records']:
        own = census.re.search(r'\b' + item['type'] + r' as serde_core::de::Deserialize>::deserialize', symbol)
        if own and any(x.startswith(tuple(n.encode() for n in item['names'])) for x in text):
            return item['component'], item.get('dependency')
    if ' as serde_core::de::Deserialize>::deserialize::TupleVisitor<' in symbol:
        return 'foundation', 'vendored-crates'
    return None, None


census.attribution = attribution


def helper_texts(t, fn, start, inner=census.helper_texts):
    """Also the registered names of the directly called functions."""
    out = inner(t, fn, start)
    for o, k, _, _ in fn[2]:
        if k in census.PC and t.read(start + o - 1, 1) in (b'\xe8', b'\xe9'):
            out.append(b'calls ' + labels.get(start + o + 4 + struct.unpack('<i', t.read(start + o, 4))[0], '').encode())
    return out


census.helper_texts = helper_texts


def candidates(t, objdirs, crate):
    """All builds together, without the consensus and staking records of the harness (crate::state)."""
    found = {}
    for d in objdirs:
        for a, rows in single(t, d, crate).items():
            if hit(a, t.fde[a]):
                continue
            names = census.demangle([f[0] for _, f in rows])
            keep = [r for r, n in zip(rows, names) if crate + '::state::' not in n]
            if keep:
                found.setdefault(a, []).extend(keep)
    return found


census.candidates = candidates

if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('--write', nargs='+')
    p.add_argument('--register', action='store_true')
    p.add_argument('--verify', action='store_true')
    p.add_argument('--rebuild', nargs='+')
    a = p.parse_args()
    if a.write:
        census.write(a.write)
    if a.register:
        census.register()
    if a.verify:
        d = census.verify(a.rebuild)
        print('verified', d['windows_total'], 'windows', d['bytes_total'], 'bytes', d['raw_equal_bytes'], 'raw-equal')
