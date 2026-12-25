"""Project genuine unlinked Rust ThinLTO objects. No node input."""
import argparse
from common import (ALL, HERE, LIST, Path, base_inputs, canonical, json, object_frame,
                    require, section, sha, signature, u)


def project_table(obj, sym, j, n):
    s = obj.syms[sym][2]
    data = obj.section(s)
    rs = obj.relocations(s)
    require(len(data) in (20, 132) and data == bytes(len(data)) and
            sorted(rs) == list(range(0, len(data), 4)), 'object switch extent')
    targets = []
    for k, (kind, z, add) in sorted(rs.items()):
        require(kind == 2 and obj.syms[z][2] == j and 0 <= add-k < n, 'local switch target')
        targets.append(add-k)
    return targets


def extract(directories):
    inputs = base_inputs(archived=True)
    loser = json.loads((HERE/'inputs.json').read_bytes())[hex(LIST)]['rejected']
    rejected = section(loser['source'], loser['length'])
    selected, groups, dissent = [], {}, []
    for directory in directories:
        for f in sorted(directory.glob('*/*.o')):
            grp = f.parent.name
            obj = u.Object(f.read_bytes())
            groups.setdefault(grp, {})[f.name] = sha(obj.data)
            for names, j, x, n in obj.functions():
                name = names[0]
                b = obj.section(j)[x:x+n]
                matches = [hex(a) for a in ALL if inputs[a][0] == b and (n != 6 or 'Debug' in name)]
                if not matches and (('visit_byte_buf' in name and n == 527) or
                                    ('any_num' in name and n == 705) or b == rejected):
                    orig = next(code for code, _ in inputs.values() if len(code) == n)
                    dissent.append(dict(group=grp, object=f.name, symbol=name, length=n, sha256=sha(b),
                                        rejected_list=b == rejected,
                                        differences=[k for k in range(n) if b[k] != orig[k]]))
                helper = (grp == 'std16' and
                          (n == 23 and 'Display' in name or n == 368 and 'VacantEntry' in name or
                           n == 1888 and 'drift' in name or n == 124 and 'String' in name) or
                          grp == 'arc' and n == 126 or
                          grp in ('niche', 'typed', 'buffer') and n in (209, 547, 553, 870, 886) or
                          grp == 'types-4' and n in (100, 204, 445, 2236, 2066) and
                          ('content' in name or 'rmp_serde' in name))
                if not matches and not helper:
                    continue
                records = []
                for off, (typ, z, add) in sorted(obj.relocations(j).items()):
                    if x <= off < x+n:
                        item = dict(offset=off-x, kind=typ, addend=add, symbol=obj.symbol(z))
                        if (n, off-x) in ((527, 33), (705, 20)) and matches:
                            item['targets'] = project_table(obj, z, j, n)
                        records.append(item)
                frame = obj.frame(j, x)
                require(frame is not None and frame['range'] == n, ('compiler FDE', name))
                for key in matches:
                    require(inputs[int(key, 16)][1] == [signature(r) for r in records],
                            ('compiler relocation disagreement', key))
                selected.append(dict(group=grp, object=f.name, symbol=name, section=j,
                                     offset=x, length=n, code_sha256=sha(b), matches=matches,
                                     relocations=records, frame=object_frame(frame)))
    require(set(groups) == {'std16', 'std1', 'pair', 'pair1', 'arc', 'tagged', 'types-1', 'types-4',
                            'types-16', 'niche', 'typed', 'buffer', 'mini', 'census'}, 'incomplete builds')
    require({k for row in selected for k in row['matches']} == set(map(hex, ALL)), 'incomplete inputs')
    require(any(item['rejected_list'] for item in dissent), 'list control')
    return dict(objects=groups, functions=selected, controls=dissent)


def main():
    p = argparse.ArgumentParser()
    p.add_argument('objects', type=Path, nargs=4, help='compile, decode, task and number output directories')
    p.add_argument('--export', type=Path)
    a = p.parse_args()
    obj = extract(a.objects)
    data = canonical(obj)
    if a.export:
        a.export.write_bytes(data)
    else:
        require(data == (HERE / 'objects.json').read_bytes(), 'object projection changed')
    print('PASS compiler inputs', len(ALL), 'of', len(ALL), 'projection', sha(data))
    print('PASS comparison functions', len(obj['functions']), 'dissenting layouts', len(obj['controls']))


if __name__ == '__main__':
    main()
