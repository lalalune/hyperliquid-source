"""Project only rustc outputs. No executable, ABCI registries or link results."""
from common import HERE, canonical, object_frame, one, require, sha, u
from pathlib import Path
import re
import struct
import sys


def load(files):
    funcs, tables = {}, {}
    for f in sorted(files):
        o = u.Object(f.read_bytes())
        for symbols, j, x, n in o.functions():
            rel = [[at-x, typ, o.symbol(s), add]
                   for at, (typ, s, add) in sorted(o.relocations(j).items()) if x <= at < x+n]
            fr = o.frame(j, x)
            item = dict(file=f.name, symbols=symbols, section=o.section_name(j), offset=x,
                        code=o.section(j)[x:x+n].hex(), relocations=rel,
                        frame=object_frame(fr) if fr else None)
            for name in symbols:
                require(name not in funcs, ('duplicate symbol', name))
                funcs[name] = item
        if f.name == 'leaf.o':
            for i in range(len(o.sh)):
                if not o.section_name(i).startswith('.data.rel.ro'):
                    continue
                s = o.section(i)
                r = o.relocations(i)
                require(len(s) == 40 and all(r[k][::2] == (1, 0) for k in (24, 32)), 'trait layout')
                visit, create = [o.symbol(r[k][1]) for k in (24, 32)]
                require('5visit' in visit and '6create' in create, 'trait order')
                key = re.search(r'leaf[.][.]([a-zA-Z0-9]+)\$', visit)[1]
                tables[key] = dict(layout=list(struct.unpack_from('<QQ', s, 8)), section=o.section_name(i),
                                   visit=funcs[visit], create=funcs[create])
    return funcs, tables


def extract(out, link):
    constructors, containers = {}, {}
    for k, paths in [('rlib', [out/'construct.o']), ('local', sorted((out/'linked').glob('*.o'))),
                     ('thin', sorted((link/'saved').glob('*.o')))]:
        syms, _ = load(paths)
        constructors[k] = one((x for name, x in syms.items() if '5fresh' in name), 'constructor')
    leaves, _ = load([out/'leaves.o'])
    _, tables = load([out/'leaf.o'])
    writers = {k: leaves[k] for k in ['byte', 'word', 'wide', 'real', 'index', 'signed', 'nonzero', 'digest', 'cached', 'empty', 'fixed20',
                                      'fixed32', 'text', 'packed_time', 'time', 'record']}
    require(len(tables) == 13, 'trait count')
    for table in tables.values():
        for name in ('visit', 'create'):
            symbol = one(table[name]['relocations'], 'tail call')[2]
            require(symbol in (writers if name == 'visit' else constructors['rlib']['symbols']), symbol)
    for tag, keys in [('maps', ['reserve', 'shorter', 'wider']), ('lists', ['root_1', 'root_6', 'root_4']),
                      ('small', ['root_0'])]:
        for mode in (['plain', 'pair'] if tag == 'maps' else ['plain', 'pair', 'forced']):
            syms, _ = load(sorted((out/tag/mode).glob('*.o')))
            for key in keys:
                node = dict(method=syms[key])
                if mode != 'plain':
                    edge = one(node['method']['relocations'], 'dispatch method')[2]
                    require('8dispatch' in edge and edge in syms, ('dispatch', edge))
                    node['callee'] = syms[edge]
                containers.setdefault(tag+'/'+key, {})[mode] = node
    return canonical(dict(traits=tables, writers=writers, constructors=constructors, containers=containers))


if __name__ == '__main__':
    raw = extract(*map(Path, sys.argv[1:3]))
    if len(sys.argv) == 4:
        Path(sys.argv[3]).write_bytes(raw)
    else:
        require((HERE/'objects.json').read_bytes() == raw, 'object projection differs')
    print('PASS compiler projection', sha(raw), len(raw))
