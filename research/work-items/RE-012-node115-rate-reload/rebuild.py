"""Extract the reload from a ThinLTO build, save its placed image and compare the source controls."""
import argparse
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-012-node115-registry-keys'))
sys.path.insert(0, str(HERE))
from replay import Units, stable
import gate as g

FORMS = {'same': (598, 0), 'error_by_ref': (598, 0), 'early_return': (598, 3), 'if_let': (599, None),
         'is_err': (596, None), 'guard': (569, None), 'literal_fields': (600, None)}
ROLES = {'11rate_reload6report': 'report', 'store4load': 'load', '_Unwind_Resume': 'unwind',
         'limited_display..LimitedDisplay': 'display', 'alloc6stringNtB5_6String': 'path'}
STATE = 24  # offset of the Once inside the lazy argument cache


def root(units, fragment):
    name, = (n for n in units.all if n.startswith('_ZN') and fragment in n)
    return units.func(None, (name, '', 0, 0, 0))


def describe(units, func):
    obj, _, sec, _ = func
    out = []
    for off, kind, add, sym in obj.rela(sec):
        name = stable(sym[0])
        row = dict(offset=off, kind=kind, addend=add, symbol=name)
        role = next((v for k, v in ROLES.items() if k in name), None)
        if 'build_mode9ARGUMENTS' in name:
            row['role'] = {0: 'cell', STATE: 'state'}[add+4]
        elif role in ('report', 'load', 'unwind'):
            row['role'] = role
        elif kind == 9 or role:
            child = units.func(obj, sym)
            row.update(role=role or 'function', callee_size=len(child[3]), callee=child[3].hex(),
                       callee_relocations=[r[0] for r in child[0].rela(child[2])])
        else:
            owner, section, pos = units.data(obj, sym)
            g.require(kind == 2 and add == -4, f'data {name}')
            if not list(owner.rela(section)):
                data = owner.data[section][pos:pos+sym[3]]
                row.update(role='message' if len(data) > 2 else 'template', data=data.hex())
            else:
                # Only the fields after the first pointer: a path length and
                # position, or the size and alignment of the closure.
                data = owner.data[section][8:24]
                row.update(role='location' if len(owner.data[section]) == 24 else 'vtable', data=data.hex())
        out.append(row)
    return out


def differing(node, func):
    """Byte positions that differ outside the object's own relocation fields."""
    obj, _, sec, code = func
    if len(code) != g.SIZE:
        return None
    skip = {i for r in obj.rela(sec) for i in range(r[0], r[0]+4)}
    target = node.read(g.START, g.SIZE)
    return sum(code[i] != target[i] for i in range(g.SIZE) if i not in skip)


def run(directory):
    node, windows = g.Node(), g.registry()
    units = Units(directory, 'rate-reload')
    func = root(units, '17reload_if_changed17h')
    body = func[3]
    g.require(len(body) == g.SIZE, f'extent {len(body)}')
    rel = describe(units, func)
    where = g.predict(node, windows, rel, g.Peers(node))
    image, target = g.place(body, g.START, rel, where), node.read(g.START, g.SIZE)
    g.require(image == target, f'reload differs {[hex(i) for i in range(g.SIZE) if image[i] != target[i]]}')
    record = dict(start=g.START, end=g.START+g.SIZE, offset=0, symbol=stable(func[1]),
                  source_sha256=g.sha(body), linked_sha256=g.sha(image), target_sha256=g.sha(target),
                  source_relocations=rel, placements=where, relocations=[])
    totals = dict(bytes=g.SIZE, unlinked=sum(a == b for a, b in zip(body, target)),
                  linked=g.SIZE, fields=len(rel))
    controls = []
    for name, expected in FORMS.items():
        f = root(Units(directory, name), f'{len(name)}{name}6reload17h')
        found = len(f[3]), differing(node, f)
        g.require(found == expected, f'{name} {found}')
        controls.append(dict(form=name, size=found[0], differing=found[1]))
    return dict(target_sha256=g.SHA256, totals=totals, records=[record], controls=controls), body, image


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
            g.require((HERE/name).read_bytes() == data, name+' changed')
    for c in report['controls']:
        print(c)
    print(g.check())
