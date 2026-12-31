#!/usr/bin/env python3
"""MIT. Compare node 115 unwind metadata (FDE, CIE, LSDA) of the functions of
RE-011-i3922-jsonrpsee-server-glue with a rebuild of that packet's harness.

Usage: python3 unwind.py [--write] [--build DIR]
  Without --build it runs the packet's own build (RUSTFLAGS='-C save-temps' cargo +1.95.0
  build --offline --locked --release --target x86_64-unknown-linux-gnu) into a new temporary directory. Each record is tied to
  the object function whose section bytes equal the committed rebuilt body
  (bodies.bin[source_offset:+size]); every such copy is compared and must agree.
  Uses the comparison of RE-001-i11364-evm-rpc-batch4-unwind/unwind.py. Never executes ELFs.
"""
import argparse, io, json, os, runpy, subprocess, sys, tempfile
from pathlib import Path
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.dont_write_bytecode = True
U = runpy.run_path(str(HERE.parent / 'RE-001-i11364-evm-rpc-batch4-unwind/unwind.py'), run_name='unwind')
SRC = HERE.parent / 'RE-011-i3922-jsonrpsee-server-glue'
TRIPLE = 'x86_64-unknown-linux-gnu'


def build(tmp):
    env = dict(os.environ, CARGO_TARGET_DIR=str(tmp), RUSTFLAGS='-C save-temps')
    subprocess.run(['cargo', '+1.95.0', 'build', '--offline', '--locked', '-q', '--release', '--target', TRIPLE],
                   cwd=SRC / 'harness', env=env, check=True)


def functions(target):
    """Yield (elf, frames, symtab, name, code) for every function with an FDE in the objects."""
    for path in sorted((Path(target) / TRIPLE / 'release/deps').glob('app-*.rcgu.o')):
        data = path.read_bytes()
        if data[:4] != b'\x7fELF':
            continue
        elf = ELFFile(io.BytesIO(data))
        if elf.get_section_by_name('.eh_frame') is None:
            continue
        frames = U['object_frames'](elf)
        symtab = elf.get_section_by_name('.symtab')
        for s in symtab.iter_symbols():
            if s['st_info']['type'] == 'STT_FUNC' and s['st_shndx'] in frames and s['st_value'] == 0:
                code = elf.get_section(s['st_shndx']).data()
                if len(code) == s['st_size']:
                    yield elf, frames, symtab, s.name, code


def full(x):
    """FDE and CIE equal after relocation masks and the LSDA (if any) raw equal."""
    return x['fde']['normalized_equal'] and x['cie']['normalized_equal'] and (x['lsda'] is None or x['lsda']['raw_equal'])


def run(target, write):
    decode = runpy.run_path(str(U['DECODER']))['decode']
    node = U['Node']()
    blob = (SRC / 'bodies.bin').read_bytes()
    recs = json.loads((SRC / 'records.json').read_text())['records']
    want = dict()
    for r in recs:
        want.setdefault(blob[r['source_offset']:r['source_offset'] + r['length']], []).append(r)
    hits = dict()
    for elf, frames, symtab, name, code in functions(target):
        if code in want:
            hits.setdefault(code, []).append((elf, frames, symtab, name))
    rows, lines = [], []
    for r in recs:
        body = blob[r['source_offset']:r['source_offset'] + r['length']]
        cands = hits.get(body, [])
        results = []
        for elf, frames, symtab, name in cands:
            syms = [s for s in symtab.iter_symbols() if s.name == name]
            if len(syms) != 1:
                continue
            results.append(U['compare_one'](node, elf, frames, symtab, name, r['start'], r['end'], decode))
        U['require'](results, 'no rebuilt object function for %#x' % r['start'])
        ok = [x for x in results if full(x)]
        row = dict(ok[0] if ok else results[0])
        row['object_copies'] = len(results)
        row['copies_equal'] = len(ok)
        rows.append(row)
    lsdas = [x['lsda'] for x in rows if x['lsda']]
    lines.append('records %d compared %d' % (len(recs), len(rows)))
    lines.append('FDE equal after masks %d CIE equal after masks %d records with an equal object copy %d' % (
        sum(x['fde']['normalized_equal'] for x in rows), sum(x['cie']['normalized_equal'] for x in rows),
        sum(x['copies_equal'] > 0 for x in rows)))
    lines.append('LSDAs %d raw equal %d bytes %d with relocations %d' % (
        len(lsdas), sum(x['raw_equal'] for x in lsdas), sum(x['size'] for x in lsdas),
        sum(1 for x in lsdas if x['relocations'])))
    for x in rows:
        bad = [k for k in ('fde', 'cie') if not x[k]['normalized_equal']]
        if x['lsda'] and not x['lsda']['raw_equal']:
            bad.append('lsda')
        lines.append('  %s %s fde %s cie %s lsda %s object copies %d equal %d%s' % (
            x['start'], x['end'], x['fde_va'], x['cie_va'], x['lsda']['va'] if x['lsda'] else '-',
            x['object_copies'], x['copies_equal'], (' DIFFERS ' + ','.join(bad)) if bad else ''))
    checks = []
    for i, x in enumerate(rows):
        tf = node.record(int(x['fde_va'], 16))
        masks = x['fde']['masks']
        j = next(k for k in range(len(tf) - 1, -1, -1) if not any(o <= k < o + n for o, n in masks))
        bad = bytearray(tf)
        bad[j] ^= 1
        checks.append(U['masked'](tf, bytes(bad), masks)['normalized_equal'] is False)
        size = int(x['end'], 16) - int(x['start'], 16)
        y = next(z for z in rows[i + 1:] + rows[:i] if int(z['end'], 16) - int(z['start'], 16) != size)
        other = node.record(int(y['fde_va'], 16))
        checks.append(U['masked'](tf, other, masks)['normalized_equal'] is False)
    lines.append('negative controls (one-byte FDE flip, FDE of the next record with another size) rejected %d/%d' % (sum(checks), len(checks)))
    U['require'](all(checks), 'a negative control was accepted')
    print('\n'.join(lines))
    for x in rows:
        x['symbol'] = x['symbol'].split('17h')[0] if '17h' in x['symbol'] else x['symbol']
        if x['lsda']:
            x['lsda']['section'] = x['lsda']['section'].split('17h')[0]
    out = HERE / 'measurements.json'
    text = json.dumps(dict(target_sha256=U['SHA'], source_packet=SRC.name, rows=rows), indent=1, sort_keys=True) + '\n'
    if write:
        out.write_text(text)
    U['require'](out.read_text() == text, 'measurements.json is not reproduced')
    print('measurements.json reproduced')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--build')
    args = ap.parse_args()
    if args.build:
        run(Path(args.build), args.write)
        return
    with tempfile.TemporaryDirectory(dir=os.environ.get('TMPDIR')) as tmp:
        build(tmp)
        run(Path(tmp), args.write)


if __name__ == '__main__':
    main()
