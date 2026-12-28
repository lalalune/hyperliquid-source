"""TaggedSerializer::serialize_newtype_variant over map payloads, JSON compact and indented, compared with node #115.

Without arguments: replay bodies.bin and comparison.json against the target.
--build DIR compiles the harness and compares it with the stored record; --write replaces the record and registers.

The operand checks are those of RE-002-i11389-pretty-l1map-optstr-p10.
"""
import argparse
import importlib.util
import json
from pathlib import Path
import re

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location('tagged_map_base', HERE.parent / 'RE-002-i11389-pretty-l1map-optstr-p10/rebuild.py')
B = importlib.util.module_from_spec(spec)
spec.loader.exec_module(B)
B.HERE, B.REL = HERE, HERE.relative_to(ROOT).as_posix()
B.SHARD = ROOT / 'research/byte-windows/aw-tagged-map-variants.json'
PREFIX = B.PREFIX = 'node115-aw-tagged-map-variant-'
# Nothing of this harness stands in for a library function.
B.STAND_IN = re.compile('(?!)')
# Address: JSON form, key and value of the map. The types follow from the map writer each function calls.
CASES = {
    0x2614af0: ('compact', 'String', 'u64'), 0x2617530: ('compact', 'String', 'u8'),
    0x2627ad0: ('compact', 'u64', 'bool'), 0x2629e30: ('compact', 'String', 'bool'),
    0x2628110: ('compact', 'String', 'Option<String>'), 0x261eef0: ('compact', 'String', 'Option<u64>'),
    0x26196b0: ('indented', 'String', 'u64'), 0x26230c0: ('indented', 'String', 'u8'),
    0x2618460: ('indented', 'u64', 'bool'), 0x2622cb0: ('indented', 'String', 'bool'),
    0x2615ef0: ('indented', 'String', 'Option<String>'), 0x261d540: ('indented', 'String', 'Option<u64>'),
}


def plain(name):
    return re.sub(r'\b(?:alloc::string|core::option)::', '', B.clean(name))


def relevant(name):
    return 'TaggedSerializer' in B.clean(name) and 'serialize_newtype_variant::<tagged_map_variants::L1Map<' in B.clean(name)


B.relevant = relevant


def case(name):
    text = plain(name)
    key, value = re.search(r'serialize_newtype_variant::<tagged_map_variants::L1Map<(\w+), (.*)>>$', text).groups()
    return 'indented' if 'PrettyFormatter' in text else 'compact', key, value


def windows(report):
    rows = []
    for r in report['records']:
        kind, key, value = CASES[r['start']]
        rows.append(dict(
            id=f'{PREFIX}{r["start"]:x}', target='node115', component='action-wire', dependency='vendored-crates',
            label=f'serde TaggedSerializer::serialize_newtype_variant, {kind} JSON, payload L1Map<{key}, {value}> ({r["start"]:#x})',
            source_kind='serde 1.0.229 and serde_json 1.0.154 generic compiled by rustc 1.95.0 from an independent harness; the map type is a layout and writer model',
            start=r['start'], end=r['end'], target_body_sha256=r['target_body_sha256'],
            boundary_basis='Complete #115 .eh_frame FDE and compiled STT_FUNC with equal length',
            evidence=f'{B.REL}/comparison.json',
            source=dict(path=f'{B.REL}/bodies.bin', encoding='binary', offset=r['source_offset'], length=r['end'] - r['start'],
                        body_sha256=r['source_body_sha256']),
            relocations=dict(path=f'{B.REL}/comparison.json', pointer=['records', len(rows), 'relocations'])))
    return rows


B.windows = windows


# Packets that rebuilt the map writers from L1Map iterators of known key and value.
WRITERS = ('RE-002-i3929-json-collect-seq-p10', 'RE-002-i11389-pretty-l1map-optstr-p10', 'RE-002-i11389-pretty-l1map-optu64-p09')


def writers():
    """Address of each map writer on record, with the JSON form, key and value of its iterator."""
    out = {}
    for packet in WRITERS:
        for r in json.loads((HERE.parent / packet / 'comparison.json').read_text(encoding="utf-8"))['records']:
            text = plain(r['symbol'])
            found = re.search(r'::collect_seq::<json_collect_seq::Iter<(\w+), (.*)>>$', text)
            if found:
                out[r['start']] = 'indented' if 'PrettyFormatter' in text else 'compact', *found.groups()
    return out


def verify(report):
    """The map writer that each function calls must be the one of its own payload type."""
    known = writers()
    B.require([r['start'] for r in report['records']] == sorted(CASES), 'function set')
    for r in report['records']:
        kind, key, value = CASES[r['start']]
        B.require(case(r['symbol']) == (kind, key, value), 'payload type')
        writer, = [o for o in r['operands'] if '::collect_seq::<' in o.get('symbol', '')]
        on_record = known.get(int(writer['address'], 16))
        B.require(on_record in (None, (kind, key, value)), 'recorded map writer')
        print(hex(r['start']), r['end'] - r['start'], kind, f'L1Map<{key}, {value}>', 'raw', r['raw_equal_bytes'], 'relocations',
              len(r['relocations']), 'writer', writer['address'], writer['bytes'], 'same type on record' if on_record else 'not on record')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build', type=Path)
    parser.add_argument('--reuse', action='store_true', help='search the objects of a finished --build DIR')
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    image = B.Image((ROOT / 'artifacts/node/115/hl-node').read_bytes())
    if args.build:
        objects = B.build(args.build, args.reuse)
        found = {}
        B.demangle(sorted(objects.functions))
        by_case = {case(n): n for n in objects.functions if relevant(n)}
        for start, want in CASES.items():
            name = by_case[want]
            found[start] = (0, name, B.check(image, objects, name, start), 1)
        code, records = B.record(image, objects, found)
        report = dict(schema_version=1, target_sha256=B.SHA, bodies_sha256=B.digest(code), toolchain='rustc 1.95.0', records=records)
        text = B.lines(report)
        if args.write:
            (HERE / 'bodies.bin').write_bytes(code)
            (HERE / 'comparison.json').write_text(text, encoding="utf-8")
            B.register(report)
        else:
            B.require((HERE / 'bodies.bin').read_bytes() == code and (HERE / 'comparison.json').read_text(encoding="utf-8") == text, 'rebuild differs')
            print('rebuild equals the stored record')
    report = json.loads((HERE / 'comparison.json').read_text(encoding="utf-8"))
    verify(report)
    B.replay(image, (HERE / 'bodies.bin').read_bytes(), report)


if __name__ == '__main__':
    main()
