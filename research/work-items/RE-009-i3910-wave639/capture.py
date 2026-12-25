#!/usr/bin/env python3
"""Extract *unlinked* compiler sections from the account visitor build."""
from argparse import ArgumentParser
from hashlib import sha256
import json
from pathlib import Path
import sys

from unwind_compare_115 import Object, require

ap = ArgumentParser(description=__doc__)
ap.add_argument("build", type=Path, help="account visitor work directory with reader.*.rcgu.o")
args = ap.parse_args()


def sha(b):
    return sha256(b).hexdigest()


def main():
    entries, selected = {}, {}
    for f in sorted(args.build.glob('reader.*.rcgu.o')):
        o = Object(f.read_bytes())
        for names, i, v, n in o.functions():
            for name in names:
                entries.setdefault(name, []).append((f, o, i, v, n))
                if n in (2066, 2058, 5937) and '9any_inner' in name:
                    require(n not in selected, 'ambiguous decoder')
                    selected[n] = name
    require(len(selected) == 3, 'incomplete object set')
    objects, roots, children = {}, {}, {}

    def extract(name, root=False):
        (f, obj, section, offset, size), = entries[name]
        objects.setdefault(f.name, sha(obj.data))
        body = obj.body(section, offset, size)[0]
        refs = [[at-offset, kind, addend, obj.symbol(idx)]
                for at, (kind, idx, addend) in sorted(obj.relocations(section).items())
                if offset <= at < offset + size]
        out = dict(name=name, object=f.name, index=section, length=size, offset=offset,
                   sha256=sha(body), fields=refs)
        if root:
            unwind = obj.frame(section, offset)
            out['frame'] = {k: (v.hex() if isinstance(v, bytes) else v)
                            for k, v in unwind.items()
                            if k in ('range', 'cfa', 'cie', 'personality', 'lsda', 'types')}
            print('root', size, name, sha(body), len(refs), file=sys.stderr)
        else:
            out['unlinked'] = body.hex()
        return out

    for size, name in sorted(selected.items()):
        roots[size] = row = extract(name, True)
        if size == 5937:
            continue
        for offset, kind, _, symbol in row['fields']:
            if kind == 4 and symbol in entries and symbol not in children:
                children[symbol] = h = extract(symbol)
                print('child', size, offset, h['length'], h['index'], symbol, file=sys.stderr)
    report = dict(objects=objects, roots=roots, children=children)
    print(json.dumps(report, sort_keys=True, indent=1))


if __name__ == '__main__':
    main()
