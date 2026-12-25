#!/usr/bin/env python3
"""Unwind records of registered functions whose record is still open, from compiled objects.

  harvest.py OUT.json OBJECT_DIR...     each OBJECT_DIR is one build; the result keeps the build's name per record

A compiled function counts for a node function if it has the same size, equal code outside relocation fields and only
psABI relaxations. The record is kept only if it equals the node after its link fields are computed (register.py).
"""
import sys
sys.dont_write_bytecode = True
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
import importlib.util, json, os
from pathlib import Path
ROOT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location('reg', ROOT / 'research/work-items/RE-002-node115-unwind-data-windows/register.py')
R = importlib.util.module_from_spec(spec); spec.loader.exec_module(R)
unwind = R.unwind
G = {}

def setup():
    R.SHARDS = {'.eh_frame': None, '.gcc_except_table': None}
    layout, windows, others = R.Layout(unwind.load_target()), R.text_windows(), R.other_data_windows()
    by = defaultdict(list); need = {}
    for s, f in layout.target.fdes.items():
        w = windows.get(s)
        if not w or w[0] != f['end']: continue
        e = not R.overlaps(others, f['fde'], f['fde'] + 8)
        l = f['lsda'] is not None and not R.overlaps(others, f['lsda'], f['lsda'] + 4)
        if e or l:
            need[s] = (e, l); by[f['end'] - s].append(s)
    G.update(layout=layout, windows=windows, by=by, need=need, others=others)

def fields(obj, section, lo, hi):
    return sorted((at - lo, k, obj.symbol(sym), add) for at, (k, sym, add) in obj.relocations(section).items() if lo <= at < hi)

def table(R, layout, start, made, owner):
    """R.lines_for, but the FDE may differ from the node in its closing DW_CFA_nop padding (4 or 8 bytes) only."""
    lines = R.lines_for(start, made, owner, layout)
    if lines != 'FDE differs after filling' or made['lsda'] is None: return lines
    node = layout.target.fdes[start]
    ours = bytearray(R.fill_fde(made['fde'], node['fde'], start, made['cie_va'], node['lsda']))
    size = 4 + int.from_bytes(layout.bytes('.eh_frame', node['fde'], 4), 'little')
    theirs = bytearray(layout.bytes('.eh_frame', node['fde'], size))
    ours[:4] = theirs[:4] = bytes(4)
    if abs(len(ours) - len(theirs)) != 4 or ours.rstrip(b'\0') != theirs.rstrip(b'\0'): return lines
    lsda = R.fill_lsda(made['lsda'], node['lsda'], made['entries'])
    if lsda != layout.bytes('.gcc_except_table', node['lsda'], len(lsda)): return 'table differs after filling'
    fields = [f'{at}:type-entry:{slot:x}:0' for at, slot in made['entries']]
    return [('.gcc_except_table', node['lsda'], lsda, start, owner, fields)]

def scan(folder):
    layout, target = G['layout'], G['layout'].target
    found, refused = {}, Counter()
    for path in sorted(Path(folder).rglob('*')):
        if not path.is_file() or path.is_symlink(): continue
        blob = path.read_bytes()
        if blob[:4] != b'\x7fELF' or blob[16:20] != b'\x01\x00\x3e\x00': continue
        try: obj = unwind.Object(blob)
        except Exception as e: refused['object ' + type(e).__name__] += 1; continue
        for names, shndx, offset, size in obj.functions():
            hits = [s for s in G['by'].get(size, ()) if s not in found]
            if not hits: continue
            body, masks = obj.body(shndx, offset, size)
            frame = None
            for s in hits:
                code = target.body(s, size)
                if not (unwind.same_code(body, masks, code) and obj.relaxed(shndx, offset, body, code)): continue
                frame = frame or obj.frame(shndx, offset)
                if not frame: refused['no frame'] += 1; break
                i, pos, end, (cie_blob, cie), cie_at = obj._sites[shndx, offset]
                data = obj.section(i); rels = obj.relocations(i)
                row = dict(start=s, symbol=names[0], fde=data[pos:end].hex(), fde_relocations=fields(obj, i, pos, end),
                           cie=cie_blob.hex(), cie_relocations=fields(obj, i, cie_at, cie_at + len(cie_blob)), lsda=None)
                if cie['lsda_encoding'] is not None and pos + 17 in rels:
                    sec, at = obj.place(rels[pos + 17]); n = len(frame['lsda'])
                    row.update(lsda=obj.section(sec)[at:at + n].hex(), lsda_relocations=fields(obj, sec, at, at + n))
                try:
                    made = R.from_object(row, layout)
                    made = made if isinstance(made, str) else table(R, layout, s, made, G['windows'][s][1:])
                except (ValueError, KeyError, IndexError) as e: made = type(e).__name__
                if isinstance(made, str): refused[made] += 1; continue
                row.update(build=Path(folder).name, object=path.name, free_code=size - len(masks))
                found[s] = row
    return folder, found, refused

if __name__ == '__main__':
    setup(); need = G['need']; F = G['layout'].target.fdes
    print('open functions', len(need), flush=True)
    rows, refused = {}, Counter()
    with ProcessPoolExecutor(int(os.environ.get('PROCS', '5'))) as ex:
        for folder, found, r in ex.map(scan, sys.argv[2:]):
            refused += r; new = {s: x for s, x in found.items() if s not in rows}; rows.update(new)
            print(Path(folder).name, len(found), len(new), flush=True)
    e = sum(len(rows[s]['fde']) // 2 for s in rows if need[s][0]); l = sum(len(rows[s]['lsda'] or '') // 2 for s in rows if need[s][1])
    print('records', len(rows), 'fde bytes', e, 'lsda bytes', l, dict(refused.most_common(12)))
    Path(sys.argv[1]).write_text(json.dumps(dict(records=[rows[s] for s in sorted(rows)])))
