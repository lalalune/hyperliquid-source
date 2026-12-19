"""risk-lead owner moves (issue 3916): print the evidence for each risk row of moved-windows.tsv that this script covers.

Run from the repository root: python3 research/work-items/RE-001-node115-function-owners/risk_moves.py
"""
import csv
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
MOVES = {
    0x1910830: ('RE-008-alt-exchange-book-records/census.json', 'windows', 'symbol', 'RateCurve'),
    0x3098940: ('RE-008-alt-exchange-book-records/census.json', 'windows', 'symbol', 'RateCurve'),
    0x4b3ae10: ('RE-008-alt-exchange-book-records/census.json', 'windows', 'symbol', 'RateCurve'),
    0x274e320: ('RE-001-node115-p11-newtype-rmp-shims/comparison.json', 'records', 'name', 'AbstractionReturns'),
    0x446b580: ('RE-001-node115-p11-newtype-rmp-shims/comparison.json', 'records', 'name', 'AbstractionReturns'),
    0x5aeb640: ('RE-001-node115-p11-newtype-rmp-shims/comparison.json', 'records', 'name', 'AbstractionReturns'),
}


def main():
    with (HERE / 'type-owners.tsv').open() as fh:
        owners = {r['type']: r for r in csv.DictReader(fh, delimiter='\t')}
    with (HERE / 'moved-windows.tsv').open() as fh:
        moved = {int(r['start_va'], 16): r for r in csv.DictReader(fh, delimiter='\t')}
    for t in sorted({m[3] for m in MOVES.values()}):
        r = owners[t]
        print(f'type-owners {t}: {r["owner"]} ({r["basis"]})')
    for start, (path, key, field, t) in sorted(MOVES.items()):
        doc = json.loads((ROOT / 'research/work-items' / path).read_text())
        rec = [w for w in doc[key] if w['start'] == start]
        assert len(rec) == 1, hex(start)
        name = rec[0][field]
        lit = rec[0].get('checked_literals')
        row = moved[start]
        ok = f'::{t} ' in name or f'::{t}>' in name or f'exch::{t} ' in name
        print(f'{start:#x} {row["old_component"]}->{row["new_component"]} names {t}: {ok}'
              + (f' checked_literals={lit}' if lit is not None else '') + f' | {name[-150:]}')
        assert ok and owners[t]['owner'] == 'component:' + row['new_component']


LOADS = [
    (0x25d3a80, 540, 'TemplateRole', 'StandaloneOutcomeQuestionOutcome'),
    (0x44647c0, 540, 'TemplateRole', 'StandaloneOutcomeQuestionOutcome'),
    (0x54797f0, 540, 'TemplateRole', 'StandaloneOutcomeQuestionOutcome'),
    (0x3c04a00, 17, 'Outcome', 'OutcomeSettledOutcome'),
    (0x3c05340, 17, 'SettledOutcome', 'SettledOutcome'),
    (0x3c0bf40, 17, 'Question', 'Question'),
]
"""Moves whose evidence is a string load in the #115 body itself: (start, size, type, literal the body must load)."""


def string_loads(start, size):
    """Printable text at every rip-relative operand of the body that reaches .rodata, directly or through a RELATIVE-relocated slot."""
    import capstone
    from elftools.elf.elffile import ELFFile
    from elftools.elf.relocation import RelocationSection
    path = ROOT / 'artifacts/node/115/hl-node'
    data = path.read_bytes()
    with path.open('rb') as fh:
        elf = ELFFile(fh)
        secs = [(s['sh_addr'], s['sh_addr'] + s['sh_size'], s['sh_offset'], s.name) for s in elf.iter_sections() if s['sh_addr']]
        rel = {}
        for s in elf.iter_sections():
            if isinstance(s, RelocationSection):
                for r in s.iter_relocations():
                    if r['r_info_type'] == 8:
                        rel[r['r_offset']] = r['r_addend']

    def where(va):
        return next(((a, o, n) for a, b, o, n in secs if a <= va < b), None)

    def read(va, n):
        a, o, _ = where(va)
        return data[o + va - a:o + va - a + n]

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    out = []
    for ins in md.disasm(read(start, size), start):
        for op in ins.operands:
            if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
                t = ins.address + ins.size + op.mem.disp
                w = where(t)
                if not w:
                    continue
                if w[2] == '.rodata':
                    out.append((ins.address, 'lea', read(t, 40)))
                for k in range(0, 64, 8):
                    q = rel.get(t + k)
                    if q is not None and where(q) and where(q)[2] == '.rodata':
                        out.append((ins.address, f'slot {t + k:#x}', read(q, 40)))
    return out


def check_loads():
    with (HERE / 'type-owners.tsv').open() as fh:
        owners = {r['type']: r for r in csv.DictReader(fh, delimiter='\t')}
    with (HERE / 'moved-windows.tsv').open() as fh:
        moved = {int(r['start_va'], 16): r for r in csv.DictReader(fh, delimiter='\t')}
    for start, size, t, lit in LOADS:
        hits = [h for h in string_loads(start, size) if lit.encode() in h[2]]
        row = moved[start]
        print(f'{start:#x} {row["old_component"]}->{row["new_component"]} {t} ({owners[t]["owner"]}, {owners[t]["basis"]}): '
              f'{len(hits)} load(s) of {lit!r}')
        for at, how, text in hits[:3]:
            print(f'    {at:#x} {how} {text!r}')
        assert hits and owners[t]['owner'] == 'component:' + row['new_component']


if __name__ == '__main__':
    main()
    check_loads()
