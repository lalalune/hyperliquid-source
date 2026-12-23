"""Classify where each partial vendored-crates row of node #115 differs from its registered candidate body.

Static only. Inputs: the #115 ELF and, for --freeze, the registry and catalogue. --freeze copies the candidate bodies
of every vendored-crates node115 window whose non-relocation bytes differ into candidates.bin and rows.json; the
default run (and --check) reads only those frozen files and the ELF, so it does not depend on later registry edits.
Run from the repo root: python3 research/work-items/RE-002-i11389-partial-rows-classified/classify.py [--freeze|--check]
"""
import json
import sys
from pathlib import Path

import capstone

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections


def text():
    raw = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    (t,) = [s for s in sections(raw) if s['name'] == '.text']
    whole = raw[t['offset']:t['offset'] + t['size']]
    return (lambda a, n: raw[t['offset'] + a - t['address']:t['offset'] + a - t['address'] + n]), whole


def freeze():
    cat = json.loads((ROOT / 'research/catalogue/byte-coverage.json').read_text())
    part = {w['id']: w for w in cat['windows'] if w.get('target') == 'node115' and w.get('dependency') == 'vendored-crates'
            and w['equal_non_relocation_bytes'] != w['non_relocation_bytes']}
    reg = {}
    for f in [ROOT / 'research/byte-windows.json'] + sorted((ROOT / 'research/byte-windows').glob('*.json')):
        for w in json.loads(f.read_text()).get('windows', []):
            if w.get('id') in part:
                reg[w['id']] = w
    blob = bytearray()
    rows = []
    for wid in sorted(part, key=lambda k: part[k]['start']):
        w = reg[wid]
        s = w['source']
        body = (ROOT / s['path']).read_bytes()[s['offset']:s['offset'] + s['length']]
        rows.append({'id': wid, 'start': w['start'], 'end': w['end'], 'label': w['label'], 'source_path': s['path'],
                     'source_offset': s['offset'], 'candidate_offset': len(blob), 'length': len(body),
                     'differing_offsets': part[wid]['non_relocation_difference_offsets']})
        blob += body
    (HERE / 'candidates.bin').write_bytes(bytes(blob))
    (HERE / 'rows.json').write_text(json.dumps(rows, indent=1) + '\n')


def classify():
    tb, whole = text()
    rows = json.loads((HERE / 'rows.json').read_text())
    blob = (HERE / 'candidates.bin').read_bytes()
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    out = []
    for r in rows:
        n = r['end'] - r['start']
        tgt = tb(r['start'], n)
        src = blob[r['candidate_offset']:r['candidate_offset'] + r['length']]
        diffs = set(r['differing_offsets'])
        raw = set(i for i in range(min(n, len(src))) if tgt[i] != src[i])
        if not diffs <= raw:
            out.append({'id': r['id'], 'start': hex(r['start']), 'bytes': n, 'differing_bytes': len(diffs),
                        'class': 'stale-in-catalogue', 'differences': ['recorded differing offsets are equal in the registered candidate']})
            continue
        kinds = []
        if len(src) != n:
            kinds.append('length')
        tins = {i.address: i for i in md.disasm(tgt, 0)}
        sins = {i.address: i for i in md.disasm(src, 0)}
        for a, ti in sorted(tins.items()):
            span = set(range(a, a + ti.size))
            if not span & diffs:
                continue
            si = sins.get(a)
            if si is None or si.mnemonic != ti.mnemonic or si.size != ti.size:
                kinds.append(f'insn {ti.mnemonic}/{si.mnemonic if si else None}')
            elif ti.mnemonic == 'movabs':
                tv = tgt[a + 2:a + 10]
                kinds.append(f'imm64 {tv[::-1].hex()} x{whole.count(tv)} in .text | {src[a + 2:a + 10][::-1].hex()}')
            elif ti.op_str != si.op_str:
                k = 'imm' if ti.imm_size and set(range(a + ti.imm_offset, a + ti.imm_offset + ti.imm_size)) >= (span & diffs) else 'operand'
                kinds.append(f'{k} {ti.mnemonic} [{ti.op_str} | {si.op_str}]')
            else:
                kinds.append('same-text')
        cls = ('imm64-constant' if kinds and all(k.startswith('imm64 ') for k in kinds) else
               'operand-constant' if kinds and all(k.startswith(('imm ', 'operand ')) for k in kinds) else 'instruction')
        out.append({'id': r['id'], 'start': hex(r['start']), 'bytes': n, 'differing_bytes': len(diffs),
                    'class': cls, 'differences': kinds})
    return out


def main():
    if '--freeze' in sys.argv:
        freeze()
    res = classify()
    text_out = json.dumps(res, indent=1) + '\n'
    path = HERE / 'classes.json'
    if '--check' in sys.argv:
        if path.read_text() != text_out:
            raise SystemExit('classes.json does not reproduce')
        print('classes.json reproduces')
    else:
        path.write_text(text_out)
    from collections import Counter
    c = Counter(x['class'] for x in res)
    b = Counter()
    for x in res:
        b[x['class']] += x['bytes']
    for k in sorted(c):
        print(f'{k}\t{c[k]} rows\t{b[k]} B')
    for x in res:
        print(x['start'], x['bytes'], x['differing_bytes'], x['class'], '; '.join(x['differences'])[:150])


if __name__ == '__main__':
    main()
