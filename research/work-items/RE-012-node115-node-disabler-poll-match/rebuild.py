#!/usr/bin/env python3
"""Compare the poll of the disable worker compiled from probe/ with node #115.

Extraction, operand checks and controls are those of the checkpoint worker
packet. This file supplies the function and what its operands must be.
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
require = LINK.require

LINK.PACKET, LINK.REL = PACKET, PACKET.relative_to(ROOT).as_posix()
LINK.FUNCTIONS = {'poll': (0x5a6d200, 'Disable worker poll, node.rs:964 and :966', 'node-runtime', None)}
SYMBOL = 'node13node_disabler28_$u7b$$u7b$closure$u7d$$u7d$17h'
LINK.OWN, LINK.ID = {}, 'node-disabler-poll'
LINK.IMPORTS = {'panic_const_async_fn_resumed_panic': 'panic_const_async_fn_resumed_panic',
                'panic_in_cleanup': 'panic_in_cleanup'}
LINK.NAMED = {'drop_in_place$LT$base..sleep_seconds': 0x5a52790, '_ZN4base13sleep_seconds28_': 0x5a2f550,
              'tokio..runtime..Timer': 0x5a52490, 'LockId5scope': 0x4f28340, 'node..Signer': 0x5a4bab0}
LOCATIONS = [[964, 46], [966, 30]]
# The state's last release is the only drop_slow at this offset; the two others release the timer's handle.
RELEASES = {0x87: 0x5ce8da0, 0x98: 0x5ce86d0, 0x164: 0x5a8e4c0}
SHARD = ROOT / 'research/byte-windows/fp-node-runtime.json'


def check_thread(elf):
    """The future's vtable, installed by the launch at 0x5a6cfb0, has this poll."""
    slots = [at for at, value in elf.relative.items() if value == LINK.FUNCTIONS['poll'][0]]
    require(slots == [0x64b8ae0], 'The poll is in another table')
    require(elf.relative[slots[0] - 24] == 0x5a59220, 'The table has another drop')


LINK.check_thread = check_thread


def extract(directory):
    functions, data = LINK.load(directory)
    return LINK.describe({'poll': next(f for f in functions if SYMBOL in f[0] and 'drop_in_place' not in f[0])}, data)


def build(compiled):
    bodies, document = LINK.build(compiled)
    rows = document['operands']
    require([r['target'] for r in rows if 'location' in r] == LOCATIONS, 'A Location has another line')
    require({r['offset']: int(r['destination'], 16) for r in rows if 'drop_slow' in r['symbol']} == RELEASES,
            'A release leads elsewhere')
    return bodies, document


def register(document):
    """Put the row in its shard and the evidence digests in the index."""
    evidence = f'{LINK.REL}/records.json'
    record, = document['records']
    _, label, component, _ = LINK.FUNCTIONS['poll']
    for w in LINK.BASE.load_registry(ROOT)['windows']:
        require(w['target'] != 'node115' or w['evidence'] == evidence
                or w['end'] <= record['start'] or w['start'] >= record['end'], 'Window overlap')
    raw = SHARD.read_text(encoding="utf-8")
    value = json.loads(raw)
    value['windows'] = [w for w in value['windows'] if w['evidence'] != evidence] + [{
        'id': f"node115-fp-{LINK.ID}-{record['start']:x}", 'label': f"{label} ({record['start']:#x})",
        'component': component, 'target': 'node115', 'start': record['start'], 'end': record['end'],
        'target_body_sha256': record['target_body_sha256'],
        'source': {'path': f'{LINK.REL}/rebuilt.bin', 'encoding': 'binary', 'offset': 0,
                   'body_sha256': record['source_body_sha256']},
        'source_kind': 'first-party clean-room rebuild',
        'boundary_basis': 'Complete FDE equal to the compiler function outside its relocation fields',
        'evidence': evidence, 'relocations': {'path': evidence, 'pointer': ['records', 0, 'relocations']}}]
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
