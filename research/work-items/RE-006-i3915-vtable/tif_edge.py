"""Secondary offline witness for the two out-of-line Tif formatting edges."""
# SPDX-License-Identifier: MIT
import argparse
import json
from pathlib import Path
import subprocess
from verify import (HERE, TARGET, Image, Review, TIF, bp, check, method, one,
                    operands, pairs, qualified, sha, table, text_at, tif)


def witness(node, build, two):
    cfg = 'two_borrows' if two else 'single'
    output = build / ('tif-' + cfg + '.elf')
    subprocess.run(['rustc', '--edition=2021', '--crate-name', 'ob_slots', '--cfg', cfg,
                    '-Copt-level=3', '-Coverflow-checks=yes', '-Ccodegen-units=16',
                    '-Clto=thin', '-Csymbol-mangling-version=v0', '-Clink-arg=-Wl,--emit-relocs',
                    'tif_edge.rs', '-o', str(output)], cwd=HERE, check=True)
    src = Image(output)
    rows = []
    for v in (0x642da20, 0x64a1bd8):
        if two:
            row = tif(Review(node, src, None), v, True)
            check('other_emitted_helper' not in row and qualified(row['helper']),
                  'actual callee must match', hex(v))
        else:
            a, _ = one(src.slots('Debug', 'Option<separate::Tif>'))
            row = table(node, v, src, a)
            fn, sym = node.relative(v+24), src.relative(a+24)
            row['method'] = method(node, fn, src, sym)
            edges = pairs(node, fn, src, sym, row['method'])
            fn, sym = one((x, y) for x, y in edges if node.inside(x, '.text'))
            row['helper'] = method(node, fn, src, sym, False)
            lengths, offsets = operands(src, sym, row['helper']['operands'])
            check(src.inside(offsets, '.rodata'), 'relative name table expected')
            for i, name in enumerate(TIF):
                check(src.word(lengths+8*i) == len(name), 'relative length')
                rel = int.from_bytes(src.read(offsets+4*i, 4), 'little', signed=True)
                text_at(src, offsets+rel, name)
            check(not qualified(row['helper']), 'expected relative helper mismatch')
        outer, inner = row['method'], row['helper']
        check(outer['node_size'] == outer['source_size'] == 336 and
              inner['node_size'] == inner['source_size'] == 47, 'complete FDE extent')
        calls = [(r['node'], r['source']) for r in outer['operands'] if r['kind'] == 4]
        check(calls == [(inner['address'], inner['compiler_address'])] * 2,
              'compact and pretty must call the checked body')
        rows.append(row)
    return {'elf_sha256': sha(src.data), 'vtables': rows,
            'score': bp.summarize([r[k]['comparison'] for r in rows for k in ('method','helper')])}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('build', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    args.build.mkdir(parents=True, exist_ok=True)
    node = Image()
    report = {'target_sha256': TARGET, 'source_sha256': sha((HERE/'tif_edge.rs').read_bytes())}
    for two in (False, True):
        name = 'two_borrows' if two else 'single'
        row = report[name] = witness(node, args.build.resolve(), two)
        print(name, row['elf_sha256'], row['score'])
    raw = (json.dumps(report, indent=1)+'\n').encode()
    (args.build/'tif-replay.json').write_bytes(raw)
    reference = HERE/'tif_edge.json'
    if args.write:
        reference.write_bytes(raw)
    check(reference.read_bytes() == raw, 'different Tif report')
    print('Tif edge report', sha(raw))


if __name__ == '__main__':
    main()
