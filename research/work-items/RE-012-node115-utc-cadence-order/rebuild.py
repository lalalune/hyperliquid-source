"""Extract the gate from a ThinLTO build, save its placed image and compare the source controls."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-012-node115-registry-keys'))
sys.path.insert(0, str(HERE))
from replay import Units, stable
import gate as g

DEADLINE = 0x1570f30, 286
FORMS = {'same': (416, 0), 'payload_first': (416, 22), 'interval_last': (416, 8),
         'compared_first': (416, 8), 'borrowed': (404, None), 'plain': (357, None)}


def root(units, fragment):
    name, = (n for n in units.all if n.startswith('_ZN') and fragment in n)
    return units.func(None, (name, '', 0, 0, 0))


def describe(units, func):
    obj, _, sec, _ = func
    out = []
    for off, kind, add, sym in obj.rela(sec):
        row = dict(offset=off, kind=kind, addend=add, symbol=stable(sym[0]))
        if kind == 9:
            child = units.func(obj, sym)
            row.update(role='function', callee_size=len(child[3]), callee=child[3].hex(),
                       callee_relocations=[r[0] for r in child[0].rela(child[2])])
        else:
            owner, section, pos = units.data(obj, sym)
            data = owner.data[section]
            g.require(kind == 2 and not list(owner.rela(section)) and len(data) == 12, 'literal')
            row.update(role='literal', data=data.hex(), field=pos+add+4)
        out.append(row)
    return out


def masked(node, start, func):
    """Byte positions that differ outside the object's own relocation fields."""
    obj, _, sec, code = func
    skip = {i for r in obj.rela(sec) for i in range(r[0], r[0]+4)}
    target = node.read(start, len(code))
    return [i for i in range(len(code)) if i not in skip and code[i] != target[i]]


def run(directory):
    node, windows = g.Node(), g.registry()
    units = Units(directory, 'utc-cadence')
    func = root(units, '12ip_semaphore7Cadence4tick17h')
    body = func[3]
    g.require(len(body) == g.SIZE, f'extent {len(body)}')
    rel = describe(units, func)
    where = g.predict(node, windows, rel)
    image, target = g.place(body, g.START, rel, where), node.read(g.START, g.SIZE)
    g.require(image == target, 'gate differs')
    record = dict(start=g.START, end=g.START+g.SIZE, offset=0, symbol=stable(func[1]),
                  source_sha256=g.sha(body), linked_sha256=g.sha(image), target_sha256=g.sha(target),
                  source_relocations=rel, placements=where, relocations=[])
    totals = dict(bytes=g.SIZE, unlinked=sum(a == b for a, b in zip(body, target)),
                  linked=g.SIZE, fields=len(rel))
    # The operator alone is also the registered out-of-line deadline.
    add = root(units, 'time..Sample$u20$as$u20$core..ops..arith..Add$LT$f64$GT$$GT$3add')
    g.require(len(add[3]) == DEADLINE[1] and not masked(node, DEADLINE[0], add), 'deadline operator')
    forms = Units(directory, 'forms')
    controls = []
    for name, (size, differing) in FORMS.items():
        f = root(forms, f'5forms{len(name)}{name}17h')
        count = len(masked(node, g.START, f)) if len(f[3]) == g.SIZE else None
        g.require((len(f[3]), count) == (size, differing), f'{name} {len(f[3])} {count}')
        controls.append(dict(form=name, size=size, differing=count))
    return dict(target_sha256=g.SHA256, totals=totals, records=[record], controls=controls), body, image


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    report, raw, linked = run(args.directory)
    for name, data in [('records.json', (json.dumps(report, indent=1, sort_keys=True)+'\n').encode()),
                       ('unlinked-code.bin', raw), ('linked-code.bin', linked)]:
        if args.write:
            (HERE/name).write_bytes(data)
        else:
            g.require((HERE/name).read_bytes() == data, name+' changed')
    for c in report['controls']:
        print(c)
    print(g.check())
