"""Negative control: the same harness built with codegen-units 2 instead of 3.

Prints the compiled next_element_seed::<PhantomData<SentryIps>> bodies and whether any of them equals node #115's
0x233d5b0 outside relocations. With 3 units (rebuild.py) one does; with 2 none is expected to.
"""
import importlib.util
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('sentry_ips_seq_rebuild', HERE / 'rebuild.py')
rebuild = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rebuild)


def main():
    directory = Path(sys.argv[1])
    image = rebuild.Image((rebuild.ROOT / 'artifacts/node/115/hl-node').read_bytes())
    objects = rebuild.build(directory, False, units='2')
    rebuild.demangle(sorted(objects.functions))
    start = 0x233d5b0
    linked = image.body(start)
    reached = 0
    for name in sorted(objects.functions):
        if not rebuild.relevant(name):
            continue
        body, rows = objects.functions[name]
        fields = [f for f, _ in rows]
        equal = len(body) == len(linked) and rebuild.compare(body, linked, fields)['relocation_qualified']
        reached += equal
        print('compiled', len(body), 'B', 'equal' if equal else 'differs', rebuild.clean(name)[:140])
    print('control codegen-units=2: target', hex(start), len(linked), 'B reached by an equal body:', bool(reached))


if __name__ == '__main__':
    main()
