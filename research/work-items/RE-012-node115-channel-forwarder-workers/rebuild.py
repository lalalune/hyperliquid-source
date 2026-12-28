#!/usr/bin/env python3
"""Compare the delayed channel workers compiled from probe/ with node #115.

Extraction, operand checks and controls are those of the checkpoint worker
packet. This file supplies the functions and what their operands must be.
"""
import argparse
import importlib.util
import json
from pathlib import Path
import struct

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
SPEC = importlib.util.spec_from_file_location(
    'node_checkpoint_worker', ROOT / 'research/work-items/RE-012-node115-node-checkpoint-worker/rebuild.py')
LINK = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(LINK)
require = LINK.require

LINK.PACKET, LINK.REL = PACKET, PACKET.relative_to(ROOT).as_posix()
# X is the one-pointer item and Pair the two-pointer enum; both names are placeholders.
LINK.FUNCTIONS = {
    'worker X': (0x2e075f0, 'Delayed channel worker, one-pointer item, node/src/channel.rs', 'node-runtime', None),
    'worker Pair': (0x2e071c0, 'Delayed channel worker, two-pointer item, node/src/channel.rs', 'node-runtime', None),
    'worker drop X': (0x2de04b0, 'Delayed channel worker future drop, one-pointer item', 'node-runtime', None),
    'worker drop Pair': (0x2ddfd00, 'Delayed channel worker future drop, two-pointer item', 'node-runtime', None),
    'sender drop X': (0x2dd8a20, 'net_utils channel sender drop, one-pointer item', 'transport', None),
    'send X': (0x2cee110, 'net_utils channel send, one-pointer item', 'transport', None),
    'send Pair': (0x2ced920, 'net_utils channel send, two-pointer item', 'transport', None),
}
LINK.OWN, LINK.ID = {}, 'channel-forwarder'
LINK.IMPORTS = {'panic_const_async_fn_resumed_panic': 'panic_const_async_fn_resumed_panic',
                'panic_in_cleanup': 'panic_in_cleanup', '5abort': 'abort',
                'panic_const28panic_const_async_fn_resumed': 'panic_const28panic_const_async_fn_resumed',
                'utc3Utc3now': 'utc3Utc3now', 'signed_duration_since': 'signed_duration_since'}
# Operands whose compiler symbol is the same for several item types are named per type in extract().
LINK.NAMED = {
    'receive poll X': 0x2cddeb0, 'receive poll Pair': 0x2ce0f40, 'find_block X': 0x2ccf910, 'find_block Pair': 0x2ccfe50,
    'sender drop Pair': 0x2dd7b20, 'NaiveDateTime$C$alloc..sync..Arc$LT$node..users..X': 0x2dde4b0,
    'NaiveDateTime$C$node..users..Pair': 0x2dddbb0, 'item drop beside workers': 0x2dfe3e0,
    'item drop beside send': 0x2c9f600, 'drop_in_place$LT$base..sleep_seconds': 0x2dfeca0,
    '_ZN4base13sleep_seconds28_': 0x2d4f790, 'tokio..runtime..Timer': 0x2dfec10}
# Arc releases in code order: the delay's timer handle (two kinds), the item, the channel and its counter.
CURRENT, MULTI, ITEM, CHANNEL, COUNT = 0x5ce8da0, 0x5ce86d0, 0x5a8e7c0, 0x5a8c3e0, 0x5a8c0f0
RELEASES = {'worker X': [CURRENT, MULTI, ITEM], 'worker Pair': [CURRENT, MULTI],
            'worker drop X': [CURRENT, MULTI, ITEM, ITEM], 'worker drop Pair': [CURRENT, MULTI],
            'sender drop X': [CHANNEL, COUNT, CHANNEL, COUNT], 'send X': [ITEM, ITEM]}
SHARD = ROOT / 'research/byte-windows/fp-node-runtime.json'
LINK.check_thread = lambda elf: None
CHECK_DATA = LINK.check_data
TOKIO = b'/home/ubuntu/hl/code_Mainnet/z_vendor/tokio/'


def check_data(elf, row, destination, where):
    """The target has tokio in another directory, so compare that path from `src/` on."""
    raw = bytes.fromhex(row['data'])
    path = bytes.fromhex(row['pointers'].get('0', {}).get('text', ''))
    if len(raw) != 24 or not path.startswith(b'tokio-1.53.1/'):
        return CHECK_DATA(elf, row, destination, where)
    tail = path.split(b'/', 1)[1]
    length, *position = struct.unpack_from('<QII', elf.read(destination, 24), 8)
    require(elf.read(elf.relative[destination], length) == TOKIO + tail, f'{where}: tokio path differs')
    return {'location': 'tokio/' + tail.decode(), 'compiled': list(struct.unpack_from('<II', raw, 16)), 'target': position}


LINK.check_data = check_data


def extract(directory):
    """Select the functions by item type. The two layouts are described apart, as they share symbols."""
    result = {}
    for layout in ('workers', 'send'):
        functions, data = LINK.load(Path(directory) / layout)
        one = lambda test: next(f for f in functions if test(f))  # noqa: E731
        picked, own = {}, {}
        for item, text in (('X', 'alloc..sync..Arc$LT$node..users..X$GT$'), ('Pair', 'node..users..Pair')):
            glue = lambda name: one(lambda f: f'drop_in_place$LT${name}$LT${text}$GT$' in f[0])  # noqa: E731
            if layout == 'workers':
                sender = glue('net_utils..channel..Sender')
                own['.text.' + sender[0]] = f'sender drop {item}'
                worker = one(lambda f: 'node7channel7delayed28_' in f[0] and 'core3ptr' not in f[0]
                             and any(r[2][0].endswith(sender[0]) for r in f[2]))
                picked.update({f'worker {item}': worker, f'worker drop {item}': glue('node..channel..delayed')})
                if item == 'X':
                    picked['sender drop X'] = sender
                for word, name, function in (('Sender$LT$T$GT$4send', 'send', worker), ('PollFn', 'receive poll', worker),
                                             ('find_block', 'find_block', sender)):
                    own.update({r[2][0]: f'{name} {item}' for r in function[2] if word in r[2][0]})
            else:
                send = one(lambda f: 'channel15Sender$LT$T$GT$4send' in f[0]
                           and any('users..Pair' in r[2][0] for r in f[2]) == (item == 'Pair'))
                picked[f'send {item}'] = send
                own.update({r[2][0]: f'find_block {item}' for r in send[2] if 'find_block' in r[2][0]})
        for function in picked.values():
            own.update({r[2][0]: f'item drop beside {layout}' for r in function[2] if 'drop_in_place$LT$node..users..Pair' in r[2][0]})
        constants, tables = contents(Path(directory) / layout, picked)
        result.update(LINK.describe(picked, {k: relative(v) for k, v in data.items()} | constants, own))
        for key, found in tables.items():
            for row in result[key]['relocations']:
                if row['offset'] in found:
                    row['symbol'], row['table'] = f'jump tables of {key}', found[row['offset']]
    return {key: result[key] for key in LINK.FUNCTIONS}


def contents(directory, picked):
    """Float constants by symbol, and for each jump table operand the code offsets it holds."""
    constants, tables = {}, {}
    for path in sorted(directory.glob('target/release/deps/hl-*.node-*.rcgu.o')):
        for name, _, rows, start, _, heads, content, relocations in LINK.object_functions(path):
            for key in (k for k, f in picked.items() if f[0] == name):
                bases = {r[0] - start: r[2][3] + r[3] + 4 for r in rows if r[2][0].startswith('.rodata.')}
                for offset, _, (symbol, _, where, value, _), _ in rows:
                    if symbol.startswith('.LCPI'):
                        constants[symbol] = content(heads[where])[value:value + 8], {}
                    if offset - start in bases:
                        base = bases[offset - start]
                        end = min([b for b in bases.values() if b > base], default=1 << 32)
                        tables.setdefault(key, {})[offset - start] = [
                            r[2][3] + r[3] - (r[0] - base) - start
                            for r in sorted(relocations[where], key=lambda r: r[0]) if base <= r[0] < end]
    return constants, tables


def relative(found):
    """Cut a Location path to its length, and a tokio path to the part that does not depend on the checkout."""
    raw, pointers = found
    if len(raw) != 24 or 'text' not in pointers.get(0, {}):
        return found
    size, = struct.unpack_from('<Q', raw, 8)
    text = bytes.fromhex(pointers[0]['text'])[:size]
    text = text[text.find(b'/tokio-1.53.1/src/') + 1:]
    return struct.pack('<QQ', 0, len(text)) + raw[16:], {0: {'text': text.hex()}}


def check_tables(elf, compiled, rows):
    """Every jump table entry leads to the same code offset as the compiler's."""
    count, places = 0, {(r['function'], r['offset']): r for r in rows}
    for key, function in compiled.items():
        for row in (r for r in function['relocations'] if 'table' in r):
            base = int(places[key, row['offset']]['destination'], 16) + row['addend'] + 4
            entries = struct.unpack(f"<{len(row['table'])}i", elf.read(base, 4 * len(row['table'])))
            start = LINK.FUNCTIONS[key][0]
            require([base + e - start for e in entries] == row['table'], f'{key}: jump table differs')
            count += len(entries)
    return count


def check(elf, labels, compiled, code=None):
    """Resolve every operand, jump table entry and Arc release of the given functions."""
    rows = LINK.check_operands(elf, labels, compiled, code)
    entries, found = check_tables(elf, compiled, rows), {}
    for row in rows:
        if 'drop_slow' in row['symbol']:
            found.setdefault(row['function'], []).append(int(row['destination'], 16))
    require(found == {k: v for k, v in RELEASES.items() if k in compiled}, 'A release leads elsewhere')
    return entries


def labels_of():
    return {w['start']: w['label'] for w in LINK.BASE.load_registry(ROOT)['windows']}


def build(compiled):
    bodies, document = LINK.build(compiled)
    elf = LINK.Elf((ROOT / LINK.BASE.TARGET).read_bytes())
    document['summary']['jump_table_entries'] = check(elf, labels_of(), compiled)
    return bodies, document


def register(document):
    """Put the rows in their shard and the evidence digests in the index."""
    evidence = f'{LINK.REL}/records.json'
    for w in LINK.BASE.load_registry(ROOT)['windows']:
        for r in document['records']:
            require(w['target'] != 'node115' or w['evidence'] == evidence
                    or w['end'] <= r['start'] or w['start'] >= r['end'], 'Window overlap')
    raw = SHARD.read_text(encoding="utf-8")
    value = json.loads(raw)
    value['windows'] = [w for w in value['windows'] if w['evidence'] != evidence] + [{
        'id': f"node115-fp-{LINK.ID}-{r['start']:x}", 'label': f"{LINK.FUNCTIONS[r['function']][1]} ({r['start']:#x})",
        'component': r['component'], 'target': 'node115', 'start': r['start'], 'end': r['end'],
        'target_body_sha256': r['target_body_sha256'],
        'source': {'path': f'{LINK.REL}/rebuilt.bin', 'encoding': 'binary', 'offset': r['source_offset'],
                   'body_sha256': r['source_body_sha256']},
        'source_kind': 'first-party clean-room rebuild',
        'boundary_basis': 'Complete FDE equal to the compiler function outside its relocation fields',
        'evidence': evidence, 'relocations': {'path': evidence, 'pointer': ['records', i, 'relocations']}}
        for i, r in enumerate(document['records'])]
    SHARD.write_text(json.dumps(value, separators=(',', ':'), ensure_ascii=False) + ('\n' if raw.endswith('\n') else ''), encoding="utf-8")
    path = ROOT / 'research/byte-windows.json'
    raw = path.read_text(encoding="utf-8")
    value = json.loads(raw)
    for name in ('rebuilt.bin', 'records.json'):
        value['evidence_sha256'][f'{LINK.REL}/{name}'] = LINK.sha((PACKET / name).read_bytes())
    path.write_text(json.dumps(value, separators=(',', ':'), ensure_ascii=False) + ('\n' if raw.endswith('\n') else ''), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--objects', type=Path, help='fresh build.sh output to compare with compiled.json')
    action = parser.add_mutually_exclusive_group(required=True)
    for name in ('check', 'write', 'register'):
        action.add_argument('--' + name, action='store_true')
    args = parser.parse_args()
    encode = lambda value: (json.dumps(value, indent=1) + '\n').encode()  # noqa: E731
    if args.objects:
        fresh = encode(extract(args.objects))
        if args.write:
            (PACKET / 'compiled.json').write_bytes(fresh)
        require((PACKET / 'compiled.json').read_bytes() == fresh, 'Fresh compiler functions differ')
    bodies, document = build(json.loads((PACKET / 'compiled.json').read_bytes()))
    if args.write:
        (PACKET / 'rebuilt.bin').write_bytes(bodies)
        (PACKET / 'records.json').write_bytes(encode(document))
    require((PACKET / 'rebuilt.bin').read_bytes() == bodies
            and (PACKET / 'records.json').read_bytes() == encode(document), 'Committed evidence differs')
    if args.register:
        register(document)
    print(json.dumps(document['summary']))


if __name__ == '__main__':
    main()
