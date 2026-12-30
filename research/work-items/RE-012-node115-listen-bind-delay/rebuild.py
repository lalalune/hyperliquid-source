"""Extract the delay polls from two ThinLTO probe builds and save the placed images."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-012-node115-registry-keys'))
sys.path.insert(0, str(HERE))
from replay import Units, stable
import placement as v

PROBES = {0x2a90a50: 'listen-bind', 0x2c7f360: 'listen-bind', 0x5a2f760: 'timer'}


def root(units, fragment):
    name, = (n for n in units.all if n.startswith('_ZN') and fragment in n)
    return units.func(None, (name, '', 0, 0, 0))


def describe(units, func):
    obj, _, sec, code = func
    out = []
    for off, kind, add, sym in obj.rela(sec):
        row = dict(offset=off, kind=kind, addend=add, symbol=stable(sym[0]))
        external = sym[0] == '_Unwind_Resume'
        if external:
            row['role'] = 'function'
        elif kind in (4, 9):
            row['role'] = 'function'
            if kind == 4 or '9drop_slow' in sym[0]:
                child = units.func(obj, sym)
                row['callee_size'] = len(child[3])
                if '9drop_slow' in sym[0]:
                    row.update(callee=child[3].hex(),
                               callee_relocations=[r[0] for r in child[0].rela(child[2])])
        else:
            owner, section, pos = units.data(obj, sym)
            data, refs = owner.data[section], list(owner.rela(section))
            if '.rodata._ZN' in sym[0] or 'closure' in sym[0]:
                skip = pos+add+4
                # Two dispatch tables can share the section. Use the addressed one only.
                refs = [r for r in refs if skip <= r[0] < skip+16]
                v.require(len(refs) == 4 and all(r[1] == 2 and r[3][1] == sec for r in refs), 'table')
                row.update(role='table', skip=0, labels=[r[3][2]+r[2]-(r[0]-skip) for r in refs])
            elif len(data) == 24 and len(refs) == 1:
                v.require(pos == 0 and add == -4, 'Location start')
                files, where, at = units.data(owner, refs[0][3])
                size, line, column = struct.unpack_from('<QII', data, 8)
                path = files.data[where][at+refs[0][2]:][:size].decode()
                row.update(role='location', path=path, line=line, column=column)
                if path.endswith('listener.rs'):
                    source = (HERE.parents[2]/'src/net-utils/src/tcp/listener.rs').read_text(encoding="utf-8").splitlines()
                    text = source[line-1]
                    row['location'] = ('call' if 'tokio::time::sleep' in text else
                                       'wait' if text.startswith('async fn wait') else 'outer')
                    row['path'] = path[path.index('src/net-utils/'):]
                    v.require(row['location'] != 'outer' or 'async fn sleep_seconds' in text, 'source line')
                else:
                    row['path'] = path[path.index('library/'):]
            else:
                # SHF_STRINGS data. The linker merges each NUL-terminated entry.
                v.require(not refs and add == -4, 'literal')
                row.update(role='literal', data=data[pos:data.index(b'\0', pos)+1].hex())
        out.append(row)
    return out


def run(directory):
    node, windows = v.Node(), v.registry()
    units = {n: Units(directory, n) for n in set(PROBES.values())}
    functions = {'listen-bind': root(units['listen-bind'], '13sleep_seconds28'),
                 'timer': root(units['timer'], '8listener4wait28')}
    records, raw, linked = [], b'', b''
    totals = dict(bytes=0, unlinked=0, linked=0, fields=0, placed=0)
    for start, n in sorted(v.POLLS.items()):
        func = functions[PROBES[start]]
        body = func[3]
        v.require(len(body) == n, f'extent {start:#x} {len(body)}')
        rel = describe(units[PROBES[start]], func)
        where = v.predict(node, windows, start, rel)
        image, target = v.place(body, start, rel, where), node.read(start, n)
        residual = [dict(offset=r['offset'], kind=r['kind'], addend=r['addend'])
                    for r, (d, _) in zip(rel, where, strict=True) if d is None]
        records.append(dict(start=start, end=start+n, offset=len(raw), symbol=stable(func[1]),
                            probe=PROBES[start], source_sha256=v.sha(body), linked_sha256=v.sha(image),
                            target_sha256=v.sha(target), source_relocations=rel, placements=where,
                            relocations=residual))
        raw += body
        linked += image
        totals['bytes'] += n
        totals['unlinked'] += sum(a == b for a, b in zip(body, target))
        totals['linked'] += sum(a == b for a, b in zip(image, target))
        totals['fields'] += len(rel)
        totals['placed'] += len(rel)-len(residual)
    return dict(target_sha256=v.SHA256, totals=totals, records=records), raw, linked


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    report, raw, linked = run(args.directory)
    for name, data in [('records.json', (json.dumps(report, indent=1)+'\n').encode()),
                       ('unlinked-code.bin', raw), ('linked-code.bin', linked)]:
        if args.write:
            (HERE/name).write_bytes(data)
        else:
            v.require((HERE/name).read_bytes() == data, name+' changed')
    for r in report['records']:
        print(hex(r['start']), r['end']-r['start'], 'residual', len(r['relocations']))
    print(v.check())
