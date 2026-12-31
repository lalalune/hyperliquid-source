#!/usr/bin/env python3
"""Compare the ABCI latency sampler and its record writer compiled from probe/ with node #115.

The extraction, operand checks and controls are those of the checkpoint worker
packet. This file supplies the functions and what their operands must be.
"""
import argparse
import importlib.util
import json
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
SPEC = importlib.util.spec_from_file_location(
    'node_checkpoint_worker', ROOT / 'research/work-items/RE-012-node115-node-checkpoint-worker/rebuild.py')
LINK = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(LINK)

LINK.PACKET, LINK.REL = PACKET, PACKET.relative_to(ROOT).as_posix()
LINK.FUNCTIONS = {
    'finish': (0x51c9a70, 'ABCI latency sampler, end of a block, abci_latency_sampler.rs:70', 'node-runtime', None),
    'write': (0x4e3d2c0, 'Rolling record writer, one per record type', 'foundation', None),
    'drop': (0x4e507b0, 'Flushing drop of the lazy append writer', 'foundation', None),
    'flush': (0x1546a70, 'Flush of the rolling record writer', 'foundation', None)}
# Compiler symbol text that names one function of each body.
SYMBOLS = {'finish': 'abci_latency_sampler7Sampler6finish17h', 'write': 'records6Writer5write17h',
           'drop': 'drop_in_place$LT$base..records..Liner$GT$17h', 'flush': 'records6Writer5flush17h',
           # Already registered. Compiled here to recognize the copies that the drop glue calls.
           'file': 'Option$LT$std..io..buffered..bufwriter..BufWriter$LT$std..fs..File$GT$$GT$$GT$17h'}
LINK.OWN, LINK.ID = {'records6Writer5write': 'write', 'LT$base..records..Liner$GT$': 'drop'}, 'abci-latency-record'
LINK.IMPORTS = {'_rjem_sdallocx': '_rjem_sdallocx', 'panic_in_cleanup': 'panic_in_cleanup', 'close': 'close'}
LINK.NAMED = {
    'utc3Utc3now': 0x1629690, 'signed_duration_since': 0x162a290, 'Histogram7observe': 0x1547530,
    'Writer6rolled': 0x1546570, 'Liner3new': 0x14c3b30, 'Liner4file': 0x14c3950, 'records3put': 0x50e6e50,
    'metrics5FLUSH': 0x64ffe50, '9flush_buf': 0x1533e80, 'drop_in_place$LT$std..io..error..Error$GT$': 0x14c4d00,
    'BufWriter$LT$W$GT$$u20$as$u20$core..ops..drop..Drop': 0x582c410,
    'option..Option$LT$std..io..buffered..bufwriter..BufWriter$LT$std..fs..File': 0x4e4df70}
LINK.check_thread = lambda elf: None  # No thread starts here.


def constants(directory):
    """Floating-point constants, which the compiler emits under local .LCPI names."""
    found = {}
    for path in sorted(Path(directory).glob('target/release/deps/hl-*.rcgu.o')):
        for name, _, rows, _, _, heads, content, _ in LINK.object_functions(path):
            for _, _, (symbol, _, where, value, _), addend in rows:
                if '.LCPI' in symbol and SYMBOLS['finish'] in name:
                    LINK.require(heads[where][0] and addend == -4, 'Unexpected constant operand')
                    found[symbol] = (content(heads[where])[value:value + 8], {})
    return found


def extract(directory):
    functions, data = LINK.load(directory)
    data.update(constants(directory))
    return LINK.describe({key: next(f for f in functions if text in f[0]) for key, text in SYMBOLS.items()}, data)


def masked(function):
    rows = [{k: r[k] for k in ('offset', 'kind', 'width', 'addend')} for r in function['relocations']]
    return bytes.fromhex(function['body']), rows


def copies(compiled, document, rules, once, code=None):
    """The other addresses of the bodies in `rules`, each with its operands resolved on its own.

    The compiler emits a generic once per type and drop glue once per crate that uses it.
    Every operand must be the one of the first body, except those with a rule for this body.
    An operand named by `once` must not be shared by two copies.
    """
    elf = LINK.Elf((ROOT / LINK.BASE.TARGET).read_bytes())
    dynamic, users, found = LINK.glob_dat(elf), {}, []
    for record in [r for r in document['records'] if r['function'] in rules and 'copy_of' not in r]:
        key, (body, rows) = record['function'], masked(compiled[record['function']])
        first = {o['offset']: o for o in document['operands'] if o['function'] == key}
        for start in (int(a, 16) for a in record['equal_fdes']):
            native = (code or {}).get(start) or elf.read(start, len(body))
            result = LINK.compare(body, native, rows)
            LINK.require(result['relocation_qualified'], f'{start:#x}: code differs')
            varied = {}
            for row in compiled[key]['relocations']:
                at = start + row['offset']
                destination = LINK.struct.unpack_from('<i', native, row['offset'])[0] + at - row['addend']
                if row['kind'] == 9:
                    LINK.require(destination in elf.relative or destination in dynamic, f'{at:#x}: not a GOT slot')
                    destination = elf.relative.get(destination, dynamic.get(destination))
                text = destination if isinstance(destination, str) else hex(destination)
                test = next((t for name, t in rules[key].items() if name in row['symbol']), None)
                LINK.require(test(destination) if test else text == first[row['offset']]['destination'],
                             f'{at:#x}: unexpected operand {text}')
                if test:
                    varied[row['symbol']] = text
                if any(name in row['symbol'] for name in once):
                    LINK.require(users.setdefault(text, start) == start, f'{at:#x}: operand of another type')
            if start != record['start']:
                found.append({**{k: v for k, v in record.items() if k != 'equal_fdes'}, 'start': start,
                              'end': start + len(body), 'raw_equal_bytes': result['raw_equal_bytes'],
                              'target_body_sha256': LINK.sha(native), 'copy_of': hex(record['start']),
                              'own_operands': varied})
    return found


def bufwriter_drops(elf, registry):
    """Identify the four BufWriter destructors by compiled evidence, not display labels."""
    packet = 'research/work-items/RE-009-i3910-buf36/'
    pins = registry['evidence_sha256']

    def pinned(name):
        path = packet + name
        data = (ROOT / path).read_bytes()
        LINK.require(LINK.sha(data) == pins.get(path), f'unpinned BufWriter input: {name}')
        return data

    report = json.loads(pinned('comparison.json'))
    placed = pinned('placed.bin')
    LINK.require(report['target_sha256'] == LINK.BASE.TARGET_SHA and
                 report['placed_sha256'] == LINK.sha(placed), 'wrong BufWriter inputs')
    ids = {r['id'] for r in report['records']}
    rows = {w['id']: w for w in registry['windows'] if w['id'] in ids}
    drops = set()
    for record in report['records']:
        start, end = record['start'], record['end']
        offset = record['source_offset']
        body = placed[offset:offset + end - start]
        row = rows.get(record['id'])
        LINK.require(row and row['target'] == 'node115' and (row['start'], row['end']) == (start, end)
                     and row['target_body_sha256'] == record['target_sha256'] == LINK.sha(body)
                     and body == elf.read(start, end - start)
                     and 'bufwriter..BufWriter$LT$W$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop' in record['symbol'],
                     f'{start:#x}: invalid BufWriter destructor')
        drops.add(start)
    return drops


def rules_of(compiled, document):
    """What may differ between copies: the line writer of each type, and drop glue of each crate."""
    elf = LINK.Elf((ROOT / LINK.BASE.TARGET).read_bytes())
    destructors = bufwriter_drops(elf, LINK.BASE.load_registry(ROOT))
    extents = {f['start'] for f in elf.fdes}
    drops = {int(a, 16) for r in document['records'] if r['function'] == 'drop' and 'copy_of' not in r
             for a in r['equal_fdes']}
    files = set(LINK.masked_matches(elf, compiled['file']))
    return {'write': {'LT$base..records..Liner$GT$': lambda a: a in drops, 'records3put': lambda a: a in extents},
            'drop': {'option..Option': lambda a: a in files,
                     'BufWriter$LT$W$GT$$u20$as$u20$core..ops..drop..Drop':
                         lambda a: a in destructors}}


def build(compiled):
    bodies, document = LINK.build({key: compiled[key] for key in LINK.FUNCTIONS})
    more = copies(compiled, document, rules_of(compiled, document), ['records3put'])
    document['records'] += more
    document['summary'].update(copies=len(more), copy_bytes=sum(r['bytes'] for r in more))
    return bodies, document


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--objects', type=Path, help='fresh build.sh output to compare with compiled.json')
    action = parser.add_mutually_exclusive_group(required=True)
    for name in ('check', 'write', 'register'):
        action.add_argument('--' + name, action='store_true')
    args = parser.parse_args()
    encode = lambda value: (json.dumps(value, indent=1, sort_keys=True) + '\n').encode()  # noqa: E731
    if args.objects:
        fresh = encode(extract(args.objects))
        if args.write:
            (PACKET / 'compiled.json').write_bytes(fresh)
        LINK.require((PACKET / 'compiled.json').read_bytes() == fresh, 'Fresh compiler functions differ')
    bodies, document = build(json.loads((PACKET / 'compiled.json').read_bytes()))
    if args.write:
        (PACKET / 'rebuilt.bin').write_bytes(bodies)
        (PACKET / 'records.json').write_bytes(encode(document))
    LINK.require((PACKET / 'rebuilt.bin').read_bytes() == bodies
                 and (PACKET / 'records.json').read_bytes() == encode(document), 'Committed evidence differs')
    if args.register:
        LINK.register(document)
    print(json.dumps(document['summary'], sort_keys=True))


if __name__ == '__main__':
    main()
