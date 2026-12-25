"""Negative control: the same harness with a bare H160 tuple element instead of the derived newtype User(H160).

Copies harness/ to DIR/harness, replaces the element type, builds with codegen-units 16 and prints the compiled tuple
writers and whether any equals node #115's 0x22919d0 outside relocations. With User (rebuild.py) one does.
"""
import importlib.util
import re
from pathlib import Path
import shutil
import sys

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('rmp_user_unit_tuple_rebuild', HERE / 'rebuild.py')
rebuild = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rebuild)


def main():
    directory = Path(sys.argv[1])
    rebuild.require(not directory.exists(), f'{directory} must be new')
    copy = directory / 'harness'
    shutil.copytree(HERE / 'harness', copy)
    manifest = copy / 'Cargo.toml'
    origin = (HERE / 'harness').resolve()
    manifest.write_text(re.sub(r'path = "(\.\./[^"]+)"', lambda m: f'path = "{(origin / m.group(1)).resolve()}"', manifest.read_text()))
    main_rs = copy / 'src/main.rs'
    text = main_rs.read_text()
    for old, new in (('BTreeSet<(User, ())>', 'BTreeSet<(H160, ())>'), ('s.insert((User(H160([i; 20])), ()));', 's.insert((H160([i; 20]), ()));')):
        rebuild.require(old in text, 'harness text')
        text = text.replace(old, new)
    main_rs.write_text(text)
    rebuild.HERE = directory
    image = rebuild.Image((rebuild.ROOT / 'artifacts/node/115/hl-node').read_bytes())
    objects = rebuild.build(directory / 't', False)
    rebuild.demangle(sorted(objects.functions))
    start = 0x22919d0
    linked = image.body(start)
    reached = 0
    for name in sorted(objects.functions):
        plain = rebuild.clean(name)
        if not plain.startswith('<&(rmp_user_unit_tuple::H160, ()) as serde_core::ser::Serialize>::serialize'):
            continue
        body, rows = objects.functions[name]
        fields = [f for f, _ in rows]
        equal = len(body) == len(linked) and rebuild.compare(body, linked, fields)['relocation_qualified']
        reached += equal
        print('compiled', len(body), 'B', 'equal' if equal else 'differs', plain[:140])
    print('control bare H160 element: target', hex(start), len(linked), 'B reached by an equal body:', bool(reached))


if __name__ == '__main__':
    main()
