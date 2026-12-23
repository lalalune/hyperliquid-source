#!/usr/bin/env python3
"""Closest rebuilt bodies of lane-A functions that are not registered, and their first differences.

near.py OBJDIR    OBJDIR = the deps folder of `build.sh state` (the objects that exist before the final link)

For each target below: the #115 size, the size of the rebuilt function named by the pattern, and
the first instructions that differ (relocated fields masked; addresses are offsets from the start).
Nothing here is a window: the bodies differ.
"""
import difflib, re, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1] / 'RE-008-alt-state-decoders'))
import census as C
import capstone

NEAR = (
    (0x1e8c2c0, r'^<&mut serde_json::de::Deserializer<serde_json::read::StrRead> as serde_core::de::Deserializer>'
                r'::deserialize_struct::<<fam_a_decode::oracle_hip3::SettledOutcomeHistory as '),
    (0x18d5760, r'^<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<\[u8\]>>>::any_inner::'
                r'<<fam_a_decode::oracle_hip3::SettledOutcomeHistory as '),
)
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def text(body):
    """One line per instruction; branch targets and rip-relative operands blanked (they are relocated fields)."""
    out = []
    for i in MD.disasm(body, 0):
        if i.mnemonic.startswith('j') or i.mnemonic == 'call':
            out.append(f'{i.mnemonic} L' if not i.op_str.startswith(('q', 'r')) or 'rip' in i.op_str else f'{i.mnemonic} {i.op_str}')
        else:
            out.append(f'{i.mnemonic} ' + re.sub(r'rip [+-] 0x[0-9a-f]+', 'rip', i.op_str))
    return out


def main(objdir):
    t = C.Target()
    funcs = [(o, f) for o in map(C.Obj, C.objects(objdir, 'fam_a_decode')) for f in o.funcs]
    names = C.demangle([f[0] for _, f in funcs])
    for a, pat in NEAR:
        cands = [(o, f) for (o, f), n in zip(funcs, names) if re.search(pat, n)]
        n = t.fde[a] - a
        o, f = min(cands, key=lambda c: abs(len(c[1][1]) - n))
        target = t.read(a, n)
        tt, hh = text(target), text(f[1])
        sm = difflib.SequenceMatcher(None, tt, hh, autojunk=False)
        ops = [op for op in sm.get_opcodes() if op[0] != 'equal']
        print(f'{a:#x} #115 {n} B, rebuilt {len(f[1])} B, {len(tt)} vs {len(hh)} instructions, '
              f'{len(ops)} differing runs, ratio {sm.ratio():.4f}')
        for tag, i1, i2, j1, j2 in ops[:3]:
            print(f'    {tag} #115 [{i1}:{i2}] {tt[i1:i2][:4]} | rebuilt [{j1}:{j2}] {hh[j1:j2][:4]}')


if __name__ == '__main__':
    main(sys.argv[1])
