"""Generate the BTreeMap/BTreeSet layout harness from layouts.json.

layouts.json lists (key bytes, value bytes, supporting #115 FDE count) splits inferred
from #115 machine code: a node freeing sizes (L, L+96) has LeafNode size L, which fixes
key+value bytes S (L = round8(8 + 11*S + 4)); a split is kept when the value-array
offset 8 + 11*key_bytes (or S itself) occurs in the same function. These are search
inputs, not evidence.
"""
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
H = HERE / 'harness'


def ty(size, profile=0):
    tag = f', {profile}' if profile else ''
    if size % 8 == 0:
        return f'A8<{size // 8}{tag}>'
    if size % 4 == 0:
        return f'A4<{size // 4}{tag}>'
    if size % 2 == 0:
        return f'A2<{size // 2}{tag}>'
    return f'A1<{size}{tag}>'


MAP_PROFILES = {1: 'prof_collect', 2: 'prof_insert', 3: 'prof_remove', 4: 'prof_consume', 5: 'prof_clone'}
SET_PROFILES = {6: 'prof_set_insert', 7: 'prof_set_collect'}


PRIMS = {1: 'u8', 2: 'u16', 4: 'u32', 8: 'u64', 16: 'u128'}


def key_types(size):
    """Natural array, primitive integer and byte-array keys of one size (their inlined Ord differs)."""
    out = [ty(size)]
    if size in PRIMS:
        out.append(PRIMS[size])
    if size > 2 and f'A1<{size}>' not in out:
        out.append(f'A1<{size}>')
    return out


def main():
    layouts = json.loads((HERE / 'layouts.json').read_text())
    pairs = sorted({(k, v) for k, v, _ in layouts if k > 0})
    calls = []
    for k, v in pairs:
        for kt in key_types(k):
            if v == 0:
                calls.append(f'    pin_set::<{kt}>(); acc = acc.wrapping_add(set_ops::<{kt}>(black_box(n)));')
            else:
                calls.append(f'    pin_map::<{kt}, {ty(v)}>(); acc = acc.wrapping_add(map_ops::<{kt}, {ty(v)}>(black_box(n)));')
    if '--profiles' in sys.argv:
        for k, v in pairs:
            if v == 0:
                calls += [f'    acc = acc.wrapping_add({f}::<{ty(k, p)}>(black_box(n)));' for p, f in SET_PROFILES.items()]
            else:
                calls += [f'    acc = acc.wrapping_add({f}::<{ty(k, p)}, {ty(v, p)}>(black_box(n)));'
                          for p, f in MAP_PROFILES.items()]
    if '--heap' in sys.argv:
        for k, v in pairs:
            for p, f in MAP_PROFILES.items():
                combos = []
                if v == 0:
                    continue
                if k == 24:
                    combos += [(f'Str<{p}>', ty(v, p))]
                    if v == 24:
                        combos += [(f'Str<{p}>', f'Str<{p}>'), (f'Str<{p}>', f'VecU64<{p}>')]
                if v == 24:
                    combos += [(kt, f'{h}<{p}>') for kt in [ty(k, p)] + ([PRIMS[k]] if k in PRIMS else [])
                               for h in ('Str', 'VecU64')]
                calls += [f'    acc = acc.wrapping_add({f}::<{a}, {b}>(black_box(n)));' for a, b in combos]
            if k == 24 and v == 0:
                calls += [f'    acc = acc.wrapping_add({f}::<{h}<{p}>>(black_box(n)));'
                          for p, f in SET_PROFILES.items() for h in ('Str', 'Bytes')]
    if '--prim-profiles' in sys.argv:
        for k, v in pairs:
            if k in PRIMS and v:
                calls += [f'    acc = acc.wrapping_add({f}::<{PRIMS[k]}, {ty(v, p)}>(black_box(n)));'
                          for p, f in MAP_PROFILES.items()]
    if '--deque' in sys.argv:
        sizes = sorted(set(range(1, 257)) | set(range(264, 1025, 8)))
        # The natural type and, where that is more aligned, a byte array (align 1) of the same size.
        elems = [ty(s) for s in sizes] + [f'A1<{s}>' for s in sizes if not ty(s).startswith('A1')]
        calls += [f'    pin_deque::<{t}>(); acc = acc.wrapping_add(deque_ops::<{t}>(black_box(n)));' for t in elems]
    lib = (HERE / 'lib_template.rs').read_text().replace('// CALLS', '\n'.join(calls))
    (H / 'lib_btl/src').mkdir(parents=True, exist_ok=True)
    (H / 'lib_btl/src/lib.rs').write_text(lib)
    print(len(pairs), 'layouts,', len(calls), 'instantiations')


if __name__ == '__main__':
    main()
