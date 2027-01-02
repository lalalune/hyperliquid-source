"""Project fresh Linux rustc post-ThinLTO objects. No target input."""
import argparse
from common import ALL, HERE, Path, base_inputs, canonical, json, require, sha, u, object_frame


def extract(directories):
    inputs = base_inputs()
    selected = []
    groups = {}
    for directory in directories:
        for f in sorted(directory.glob('*/*.o')):
            grp = f.parent.name
            obj = u.Object(f.read_bytes())
            groups.setdefault(grp, {})[f.name] = sha(obj.data)
            for names, j, x, n in obj.functions():
                # Capture all key forms, including both differing iterators and
                # alternative Debug types, and helpers of the specified sizes.
                b = obj.section(j)[x:x+n]
                matched = [hex(a) for a in ALL if inputs[a][0] == b]
                interesting = (
                    grp == 'obj-focused' and n in (86, 186, 235, 439, 502, 849) or
                    grp == 'obj-writer' and n in (206, 209) or
                    grp == 'obj-sys40' and n in (196, 296, 299, 419, 421, 938) or
                    grp.startswith('layout-') and ('4Iter' in names[0] or n == 849) and n > 400)
                if not matched and not interesting:
                    continue
                reloc = []
                for off, (typ, z, add) in sorted(obj.relocations(j).items()):
                    if x <= off < x+n:
                        item = dict(offset=off-x, kind=typ, addend=add, symbol=obj.symbol(z))
                        # Resolve the Rust formatter's type string in its own
                        # .rodata; do not infer the wrapper by equal text alone.
                        if grp == 'obj-sys40' and n in (296, 299) and off-x in (38, 41):
                            sec = obj.syms[z][2]
                            require(typ == 2 and add == -4 and obj.section_name(sec).startswith('.rodata'),
                                    'formatter type name')
                            item['literal'] = obj.section(sec).decode('ascii')
                        reloc.append(item)
                fr = obj.frame(j, x)
                require(fr is not None and fr['range'] == n, 'compiler FDE')
                fields = [(r['offset'], r['kind'], r['addend']) for r in reloc]
                for key in matched:
                    require(inputs[int(key, 16)][1] == fields, ('compiler relocation disagreement', key))
                selected.append(dict(group=grp, object=f.name, symbol=names[0], section=j,
                                     offset=x, length=n, code_sha256=sha(b), matches=matched,
                                     relocations=reloc, frame=object_frame(fr)))
    require({'obj-focused', 'obj-writer', 'obj-sys40', 'layout-1', 'layout-2', 'layout-16'} <= set(groups),
            'incomplete builds')
    return dict(objects=groups, functions=selected)


def main():
    p = argparse.ArgumentParser(allow_abbrev=False)
    p.add_argument('objects', type=Path, nargs=2, help='mini.sh and layout.sh output, in order')
    p.add_argument('--export', type=Path)
    a = p.parse_args()
    obj = extract(a.objects)
    data = canonical(obj)
    if a.export:
        a.export.write_bytes(data)
    else:
        require(data == (HERE / 'objects.json').read_bytes(), 'object projection changed')
    matched = {k for row in obj['functions'] for k in row['matches']}
    print('PASS compiler inputs', len(matched), 'of', len(ALL), 'object projection', sha(data))
    print('No fresh match', [hex(a) for a in ALL if hex(a) not in matched])


if __name__ == '__main__':
    main()
