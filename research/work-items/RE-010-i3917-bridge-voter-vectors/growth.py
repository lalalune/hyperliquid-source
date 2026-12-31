"""Recheck both vectors together with the full RawVec reserve and growth paths."""
import argparse
import io
import json
import subprocess
import tempfile
from pathlib import Path

from elftools.elf.elffile import ELFFile
import collect
import steps
from collect import (ERROR, GROW, HERE, ROOT, Image, checked, destination, digest,
                     pc_rela, reject, relocs, require, size, v, validate)

FINISH = 0x43bd550
GOT = {**collect.GOT, 0x64df580: (0x635a790, '_rjem_rallocx'),
       0x64df588: (0x635a7a0, '_rjem_realloc'), 0x64df590: (0x63577f0, '_rjem_mallocx')}


def compile_witness(path, original, aligned):
    main = path/'src/main.rs'
    rust = (HERE/'witness.rs').read_text()
    if not aligned:
        rust = rust.replace('#[repr(align(32))]\n', '')
    rust += 'fn main() {\n    black_box(reserve_large as *const ());'
    require(original.count('fn main() {') == 1, 'harness root')
    main.write_text(original.replace('fn main() {', rust))
    subprocess.run(['cargo', '+1.95.0', 'rustc', '-j1', '--offline', '--locked', '--release',
                    '--bin', 'node115_error_drop', '--', '--extern', 'base=libbase.rlib',
                    '--extern', 'hard_quorum_policy=libhard_quorum_policy.rlib',
                    '-Clink-arg=-Wl,--emit-relocs', '-Ccodegen-units=2'], cwd=path, check=True)
    return (path/'target/release/node115_error_drop').read_bytes()


def inspect(node, control, data, expected):
    body, doc = collect.run(node, control, data)
    probe = Image(data, False)
    text, syms = relocs(ELFFile(io.BytesIO(data)), 'text')
    mapping = {}
    for row in doc['records']:
        for f in row['relocations']:
            t, a = f['target_va'], f['probe_va']
            require(mapping.setdefault(t, a) == a, 'vector link split')
    a = mapping[GROW]
    finish, = [d for _, d in steps.direct(probe, a)]
    mapping[FINISH] = finish
    require(probe.symbols[finish][0].endswith('11finish_grow'), 'finish symbol')
    require((size(probe, a), size(probe, finish)) == expected, 'control extents')
    out = dict(vectors=doc['records'], body_sha256=digest(body), helpers=[])
    for t, refs in [(GROW, [ERROR, FINISH, ERROR]), (FINISH, [0x64df580, 0x64df588, 0x64df590, 0x64df480])]:
        a = mapping[t]
        length = size(probe, a)
        y = probe.read(a, length)
        item = dict(target=t, probe=a, length=length, body=y.hex(), symbol=probe.symbols[a][0])
        out['helpers'].append(item)
        if length != size(node, t):
            continue
        x = node.read(t, length)
        fields = []
        for off, dest in zip(sorted(k-a for k in text if a <= k < a+length), refs, strict=True):
            k, add, idx = text[a+off]
            name = syms.get_symbol(idx).name
            src = destination(y, a, off)
            require(destination(x, t, off) == dest and mapping.setdefault(dest, src) == src, 'edge')
            if dest == FINISH:
                pc_rela(text, syms, a+off, src-a-off-4, 4)
            else:
                fn, role = GOT[dest]
                require((k, add) == (9, -4) and node.dynamic[dest] == hex(fn)
                        and fn in node.frames and name.endswith(role)
                        and v.meaning(probe.data, probe.sections, probe.dynamic, probe.symbols, 41, src)
                        == name, 'GOT')
            fields.append(dict(offset=off, width=4, type=k, addend=add, symbol=name,
                               target_va=dest, probe_va=src))
        left, right = node.extract(t, length, fields), probe.extract(a, length, fields)
        require(left['lsda'] is right['lsda'] is None, 'LSDA')
        for key in ('frame', 'common'):
            u, w = [checked(r, key, bytes.fromhex(r[key])) for r in (left, right)]
            require(u == w, 'unwind')
        item.update(node=left, compiler=right, node_body=x.hex(), fields=fields,
                    comparison=validate(y, x, a, t, fields))
        for j in range(length):
            bad = bytearray(y)
            bad[j] ^= 1
            reject(validate, bad, x, a, t, fields)
        for j in range(len(fields)):
            reject(validate, y, x, a, t, fields[:j]+fields[j+1:])
            bad = fields.copy()
            bad[j] = dict(fields[j], target_va=fields[j]['target_va']+1)
            reject(validate, y, x, a, t, bad)
        reject(validate, y[:-1], x, a, t, fields)
    return out


def measure(node, control, normal, wide, aligned):
    rows = [inspect(node, control, data, extents) for data, extents in
            [(normal, (129, 206)), (wide, (142, 206)), (aligned, (142, 233))]]
    return dict(target_sha256=v.SHA, baseline=rows[0]['helpers'], wide=rows[1]['helpers'],
                aligned=rows[2])


def replay(node, path):
    control, normal = collect.build(path)
    original = (path/'src/main.rs').read_text()
    return measure(node, control, normal, compile_witness(path, original, False),
                   compile_witness(path, original, True))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    data = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    require(digest(data) == v.SHA, 'target')
    node = Image(data, True)
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as d:
        doc = replay(node, Path(d)/'one')
        require(doc == replay(node, Path(d)/'two'), 'growth drift')
    raw = json.dumps(doc, indent=1, sort_keys=True)+'\n'
    path = HERE/'growth.json'
    if args.write:
        path.write_text(raw)
    require(raw == path.read_text(), 'growth evidence')
    print('RE-010 #3917 Linux x86-64 node #115', v.SHA)
    for row in doc['aligned']['helpers']:
        print(hex(row['target']), row['comparison']['raw_equal_bytes'], '/', row['length'],
              'raw equal, zero differences outside', len(row['fields']), 'fields')
    print('Two identical comparisons including both vector and iterator pairs.')


if __name__ == '__main__':
    main()
