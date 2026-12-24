#!/usr/bin/env python3
"""first-diff.py OBJDIR ADDR REGEX [NOPS]: the rebuilt function closest to one #115 function, and how they differ.

Among the rebuilt functions whose demangled name matches REGEX, picks the one with the highest
difflib ratio on normalised instruction text (near.py's `text`), then prints the sizes, the ratio,
the first NOPS differing runs (both sides) and the rebuilt function's call relocations.
Nothing here is a window.
"""
import difflib, re, sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import near as N

C = N.C


def main(objdir, a, rx, nops):
    t = C.Target()
    n = t.fde[a] - a
    tt = N.text(t.read(a, n))
    funcs = [f for p in C.objects(objdir, 'fam_a_decode') for f in C.Obj(p).funcs]
    names = C.demangle([f[0] for f in funcs])
    best = None
    for f, nm in zip(funcs, names):
        if re.search(rx, nm):
            hh = N.text(f[1])
            r = difflib.SequenceMatcher(None, tt, hh, autojunk=False).ratio()
            if not best or r > best[0]:
                best = (r, f, nm, hh)
    if not best:
        print(f'{a:#x} {n} B: no rebuilt function matches')
        return
    r, f, nm, hh = best
    ops = [o for o in difflib.SequenceMatcher(None, tt, hh, autojunk=False).get_opcodes() if o[0] != 'equal']
    print(f'{a:#x} {n} B vs {len(f[1])} B, {len(tt)} vs {len(hh)} ins, {len(ops)} runs, ratio {r:.4f}\n  {nm[:240]}')
    for tag, i1, i2, j1, j2 in ops[:nops]:
        print(f'  {tag} #115[{i1}:{i2}] {tt[i1:i2][:6]}\n      ours[{j1}:{j2}] {hh[j1:j2][:6]}')
    print('  rebuilt call relocations:')
    for x in C.demangle([r[2].name for r in f[2] if r[1] in (4, 9)])[:20]:
        print('   ', x[:200])


if __name__ == '__main__':
    main(sys.argv[1], int(sys.argv[2], 16), sys.argv[3], int(sys.argv[4]) if len(sys.argv) > 4 else 12)
