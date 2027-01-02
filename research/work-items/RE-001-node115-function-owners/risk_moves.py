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
        if not (len(rec) == 1):
            raise AssertionError(hex(start))
        name = rec[0][field]
        lit = rec[0].get('checked_literals')
        row = moved[start]
        ok = f'::{t} ' in name or f'::{t}>' in name or f'exch::{t} ' in name
        print(f'{start:#x} {row["old_component"]}->{row["new_component"]} names {t}: {ok}'
              + (f' checked_literals={lit}' if lit is not None else '') + f' | {name[-150:]}')
        if not (ok and owners[t]['owner'] == 'component:' + row['new_component']):
            raise AssertionError()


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
        if not (hits and owners[t]['owner'] == 'component:' + row['new_component']):
            raise AssertionError()


CALLER_MOVES = [
    (0x2bb0220, 'OutcomeEntry'),
    (0x2bb0660, 'OutcomeEntry'),
    (0x2bb1880, 'OutcomeSpec'),
    (0x2bb1ad0, 'OutcomeSpec'),
    (0x3bde060, 'OutcomeTracker'),
    (0x3bde300, 'OutcomeTracker'),
    (0x3c02f50, 'OutcomeEntry'),
    (0x3c03250, 'OutcomeEntry'),
    (0x3c03730, 'QuestionSpec'),
    (0x3c03900, 'QuestionSpec'),
    (0x3c03c10, 'QuestionSpec'),
    (0x3c04aa0, 'OutcomeSpec'),
    (0x3c04e50, 'OutcomeSpec'),
    (0x3c050b0, 'OutcomeSpec'),
    (0x3c05360, 'TaggedName'),
    (0x3c055a0, 'TaggedName'),
    (0x3c057a0, 'TaggedName'),
    (0x3c0bfe0, 'Question'),
    (0x3c0c1e0, 'Question'),
    (0x3c0c360, 'Question'),
    (0x4491020, '-'),
    (0x4648350, '-'),
    (0x4649b80, 'QuestionSpec'),
    (0x464fb00, 'OutcomeSpec'),
    (0x4658ca0, 'SettledOutcomeHistory'),
    (0x465a9e0, 'SettledOutcomeHistory'),
    (0x465cac0, 'SettledOutcomeSpec'),
    (0x465e1c0, 'SettledOutcomeHistory'),
    (0x466e1a0, 'Question'),
    (0x4d797f0, 'OutcomeEntry'),
    (0x4d79da0, 'OutcomeEntry'),
    (0x4d7aa20, 'OutcomeSpec'),
    (0x4d7adf0, 'OutcomeSpec')
]
"""Moves whose evidence is the call graph: (start, type the window serializes or decodes). Every caller chain of these bodies,
followed through dependency windows, through copy windows (xcopy/dcopy ids, whose owner the
copy registration derives) and through the moved set itself, ends in a first-party window that is not risk."""


def registry_windows():
    idx = json.loads((ROOT / "research/byte-windows.json").read_text())
    out = [w for w in idx.get("windows", []) if w.get("target") == "node115"]
    for rel in idx.get("shards", []):
        out += [w for w in json.loads((ROOT / rel).read_text())["windows"] if w.get("target") == "node115"]
    return out


def caller_index():
    """Every e8/e9 rel32 destination in .text, and every RELATIVE relocation addend: destination -> call or slot sites."""
    import numpy as np
    from elftools.elf.elffile import ELFFile
    from elftools.elf.relocation import RelocationSection
    path = ROOT / "artifacts/node/115/hl-node"
    with path.open("rb") as fh:
        elf = ELFFile(fh)
        text = elf.get_section_by_name(".text")
        base, off, size = text["sh_addr"], text["sh_offset"], text["sh_size"]
        slots = []
        for s in elf.iter_sections():
            if isinstance(s, RelocationSection):
                slots += [(r["r_addend"], r["r_offset"]) for r in s.iter_relocations() if r["r_info_type"] == 8]
    raw = np.frombuffer(path.read_bytes()[off:off + size], dtype=np.uint8)
    pos = np.nonzero((raw[:-4] == 0xE8) | (raw[:-4] == 0xE9))[0]
    rel = (raw[pos + 1].astype(np.int64) | raw[pos + 2].astype(np.int64) << 8 | raw[pos + 3].astype(np.int64) << 16
           | raw[pos + 4].astype(np.int64) << 24)
    rel = np.where(rel >= 1 << 31, rel - (1 << 32), rel)
    dest = base + pos + 5 + rel
    order = np.argsort(dest, kind="stable")
    return base + pos[order], dest[order], slots


def check_callers():
    import bisect
    import numpy as np
    with (HERE / "type-owners.tsv").open() as fh:
        owners = dict((r["type"], r) for r in csv.DictReader(fh, delimiter="\t"))
    with (HERE / "moved-windows.tsv").open() as fh:
        moved = dict((int(r["start_va"], 16), r) for r in csv.DictReader(fh, delimiter="\t"))
    wins = sorted(registry_windows(), key=lambda w: w["start"])
    starts = [w["start"] for w in wins]
    moving = set(s for s, _ in CALLER_MOVES)

    def window(va):
        i = bisect.bisect_right(starts, va) - 1
        return wins[i] if i >= 0 and wins[i]["end"] > va else None

    sites, dest, slots = caller_index()
    slot_of = dict()
    for addend, where in slots:
        slot_of.setdefault(addend, []).append(where)

    def callers(t):
        lo, hi = np.searchsorted(dest, t), np.searchsorted(dest, t, side="right")
        return [int(v) for v in sites[lo:hi]], slot_of.get(t, [])

    for start, t in CALLER_MOVES:
        row = moved[start]
        w = window(start)
        if not (w and w["start"] == start and w["component"] == row["new_component"]):
            raise AssertionError(hex(start))
        ends, unreg, seen, todo = set(), set(), set(), [(start, 0)]
        nslots = 0
        while todo:
            a, depth = todo.pop()
            calls, sl = callers(a)
            nslots += len(sl)
            for site in calls:
                c = window(site)
                if c is None:
                    unreg.add(site)
                    continue
                if c["start"] in seen:
                    continue
                seen.add(c["start"])
                copy = c["id"].startswith(("node115-xcopy-", "node115-dcopy-"))
                passes = c.get("dependency") or c["start"] in moving or copy
                if passes and depth < 8:
                    todo.append((c["start"], depth + 1))
                elif passes:
                    ends.add("deep")
                else:
                    ends.add(c["component"])
        typ = owners.get(t, dict(owner="not in type-owners"))
        print("%#x %s->%s %s (%s): caller chains end in %s; unregistered call sites %s; relocation slots %d" % (
            start, row["old_component"], row["new_component"], t, typ["owner"], sorted(ends) or "-",
            sorted(hex(s) for s in unreg) or "-", nslots))
        if not ("risk" not in ends and nslots == 0):
            raise AssertionError(hex(start))


SLOT_CHAIN_MOVES = [
    (0x4491460, 'exchange', 'l1/src/exchange/impl_outcome_deploy.rs'),
    (0x4491be0, 'exchange', 'l1/src/exchange/impl_outcome_deploy.rs'),
]


def check_slot_chains():
    """Walk every caller of each moved window up to functions that own a Location: direct e8/e9 calls, and code that
    loads a RELATIVE slot holding the function address (call [rip+slot], mov/lea of the slot).
    The walk must end only in owned FDEs of the new component (owners.tsv.gz rule own-location)."""
    import bisect
    import gzip
    import sys
    import capstone
    import numpy as np
    sys.path.insert(0, str(ROOT / 'tools'))
    import fde_extents as fx
    data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    fdes = sorted((f['start'], f['end']) for f in fx.fde_extents(data)[1])
    fstarts = [s for s, _ in fdes]

    def fde(va):
        i = bisect.bisect_right(fstarts, va) - 1
        return fdes[i] if i >= 0 and fdes[i][1] > va else None

    with gzip.open(HERE / 'owners.tsv.gz', 'rt') as fh:
        own = dict((int(r['start_va'], 16), r) for r in csv.DictReader(fh, delimiter='\t'))
    sites, dest, slots = caller_index()
    slot_of = dict()
    for addend, where in slots:
        slot_of.setdefault(addend, []).append(where)
    from elftools.elf.elffile import ELFFile
    import io
    elf = ELFFile(io.BytesIO(data))
    text = elf.get_section_by_name('.text')
    tb, to, ts = text['sh_addr'], text['sh_offset'], text['sh_size']
    raw = np.frombuffer(data[to:to + ts], dtype=np.uint8)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True

    def slot_users(where):
        found = set()
        for c0 in range(0, ts - 4, 1 << 24):
            c1 = min(ts - 4, c0 + (1 << 24))
            p = np.arange(c0, c1, dtype=np.int64)
            disp = (raw[c0:c1].astype(np.int64) | raw[c0 + 1:c1 + 1].astype(np.int64) << 8
                    | raw[c0 + 2:c1 + 2].astype(np.int64) << 16 | raw[c0 + 3:c1 + 3].astype(np.int64) << 24)
            disp = np.where(disp >= 1 << 31, disp - (1 << 32), disp)
            for q in p[tb + p + 4 + disp == where]:
                f = fde(tb + int(q))
                if f is None:
                    continue
                for i in md.disasm(data[to + f[0] - tb:to + f[1] - tb], f[0]):
                    if i.address <= tb + q < i.address + i.size and 'rip' in i.op_str:
                        if i.address + i.size + i.disp == where:
                            found.add((f[0], i.address, i.mnemonic))
        return found

    for start, comp, src in SLOT_CHAIN_MOVES:
        ends, seen, todo, edges = set(), set([start]), [start], 0
        while todo:
            a = todo.pop()
            lo, hi = np.searchsorted(dest, a), np.searchsorted(dest, a, side='right')
            users = [(fde(int(s)), int(s), 'call') for s in sites[lo:hi]]
            for where in slot_of.get(a, []):
                users += [((u, None), site, 'slot %#x %s' % (where, m)) for u, site, m in slot_users(where)]
            for f, site, kind in users:
                if f is None:
                    ends.add('no-fde')
                    continue
                c = f[0]
                edges += 1
                r = own.get(c, dict())
                if r.get('rule') == 'own-location':
                    ends.add('%s %s' % (r['owner'], r['evidence'].split(':')[0]))
                elif c not in seen:
                    seen.add(c)
                    todo.append(c)
        print('%#x -> %s: %d caller edges through %d unowned functions; chains end in %s' % (
            start, comp, edges, len(seen) - 1, sorted(ends)))
        if not (ends == set(['component:%s %s' % (comp, src)])):
            raise AssertionError(hex(start))


if __name__ == '__main__':
    main()
    check_loads()
    check_callers()
    check_slot_chains()
