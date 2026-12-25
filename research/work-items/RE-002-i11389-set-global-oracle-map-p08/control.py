"""Negative controls for the SetGlobalOracleKindMap writer (node #115 0x2274810).

usage: control.py DIR (same-elements | units-16)

same-elements: the harness with both tuple elements typed Option<DecimalString>, codegen-units 4.
units-16: the unchanged harness built with codegen-units 16.
Prints every compiled serialize_newtype_struct::<(Option<..>, Option<..>)> for the FallibleWriter serializer and whether
any equals 0x2274810 outside relocations. rebuild.py (distinct element types, codegen-units 4) reaches it.
"""
import importlib.util
import re
from pathlib import Path
import shutil
import sys

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('set_global_oracle_map_rebuild', HERE / 'rebuild.py')
rebuild = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rebuild)
SAME = [
    ('pub struct SetGlobalOracleKindMap(pub (Option<DecimalString>, Option<OtherPx>));',
     'pub struct SetGlobalOracleKindMap(pub (Option<DecimalString>, Option<DecimalString>));'),
    ('mk(i + 1).map(|d| OtherPx(d.0))', 'mk(i + 1)'),
]
EDITS = dict([('same-elements', SAME), ('units-16', [])])


def absolute(origin):
    return lambda m: 'path = "' + str((origin / m.group(1)).resolve()) + '"'


def main():
    directory, variant = Path(sys.argv[1]), sys.argv[2]
    rebuild.require(variant in EDITS, 'variant')
    rebuild.require(not directory.exists(), str(directory) + ' must be new')
    copy = directory / 'harness'
    shutil.copytree(HERE / 'harness', copy)
    manifest = copy / 'Cargo.toml'
    manifest.write_text(re.sub(r'path = "(\.\./[^"]+)"', absolute((HERE / 'harness').resolve()), manifest.read_text()))
    main_rs = copy / 'src/main.rs'
    text = main_rs.read_text()
    for old, new in EDITS[variant]:
        rebuild.require(old in text, 'harness text')
        text = text.replace(old, new)
    main_rs.write_text(text)
    rebuild.HERE = directory
    image = rebuild.Image((rebuild.ROOT / 'artifacts/node/115/hl-node').read_bytes())
    objects = rebuild.build(directory / 't', False, '16' if variant == 'units-16' else '4')
    rebuild.demangle(sorted(objects.functions))
    start = 0x2274810
    linked = image.body(start)
    reached = 0
    for name in sorted(objects.functions):
        if not rebuild.relevant(name):
            continue
        body, rows = objects.functions[name]
        fields = [f for f, _ in rows]
        equal = len(body) == len(linked) and rebuild.compare(body, linked, fields)['relocation_qualified']
        reached += equal
        print('compiled', len(body), 'B', 'equal' if equal else 'differs', rebuild.clean(name)[:170])
    print('control', variant + ': target', hex(start), len(linked), 'B reached by an equal body:', bool(reached))


if __name__ == '__main__':
    main()
