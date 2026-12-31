#!/usr/bin/env python3
"""Compare the gossip config fallback and the drop of its value with node #115.

Operand checks are those of the checkpoint worker packet. This file supplies the
functions and what their operands must be.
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

REL = PACKET.relative_to(ROOT).as_posix()
LINK.FUNCTIONS = {
    'fallback': (0x5644c40, 'Default gossip config when none loads, node/src/gossip_config.rs:113', 'node-runtime', None),
    'drop': (0x56378d0, 'Drop of the tracked or fixed gossip config', 'node-runtime', None)}
PICK = {'fallback': '4node13gossip_config15load_or_default', 'drop': 'drop_in_place$LT$node..gossip_config..ReloadableGossipConfig$GT$'}
LINK.OWN = {PICK['drop']: 'drop'}
# The loader and tracker are stand-ins. They and the two print adapters are bound by address only.
LINK.NAMED = {
    '6loader4load': 0x5644fd0, 'FileModTimeTracker$LT$T$GT$3new': 0x57d2200, '13gossip_config7PROGRAM': 0x64f0190,
    'LimitedDisplay$LT$T$GT$': 0x582a220, '$LT$$RF$T$u20$as$u20$core..fmt..Display': 0x5616320,
    '5alloc18handle_alloc_error': 0x141e251, 'btree..map..BTreeMap': 0x5249e80}
LINK.IMPORTS = {
    '_rjem_malloc': '_rjem_malloc', '_rjem_sdallocx': '_rjem_sdallocx', '7raw_vec12handle_error': '7raw_vec12handle_error',
    'panic_in_cleanup': 'panic_in_cleanup', '3utc3Utc3now': '3utc3Utc3now', '5futexNtB5_4Once4call': '4Once4call',
    '5stdio6__print': '5stdio6__print', 'DelayedFormat': 'DelayedFormat', 'NodeError$u20$as$u20$core..fmt..Display': 'NodeError',
    'drop_in_place$LT$base..NodeError$GT$': 'drop_in_place::<NodeError>'}


def extract(directory):
    _, data = LINK.load(directory)
    functions = [f for path in sorted(Path(directory).glob('target/release/deps/hl-*.rcgu.o'))
                 for f in LINK.object_functions(path)]
    picked = {}
    for key, text in PICK.items():
        (name, body, rows, value, *_), = [f for f in functions if text in f[0]]
        picked[key] = name, body, [(r[0] - value, *r[1:]) for r in sorted(rows, key=lambda r: r[0])]
    return LINK.describe(picked, data)


def labels_of():
    return {w['start']: w['label'] for w in LINK.BASE.load_registry(ROOT)['windows']}


def build(compiled):
    data = (ROOT / LINK.BASE.TARGET).read_bytes()
    require(LINK.sha(data) == LINK.BASE.TARGET_SHA, 'Target SHA-256 mismatch')
    elf, bodies, records = LINK.Elf(data), b'', []
    operands = LINK.check_operands(elf, labels_of(), compiled)
    for key, (start, *_) in LINK.FUNCTIONS.items():
        require(LINK.masked_matches(elf, compiled[key]) == [start], f'{key} is not the only equal FDE')
        rows = [{k: r[k] for k in ('offset', 'kind', 'width', 'addend')} for r in compiled[key]['relocations']]
        body = bytes.fromhex(compiled[key]['body'])
        native = elf.read(start, len(body))
        masked = {r['offset'] + i for r in rows for i in range(4)}
        for i in set(range(len(body))) - masked:
            changed = bytearray(body)
            changed[i] ^= 1
            require(not LINK.compare(bytes(changed), native, rows)['relocation_qualified'], 'Changed code matched')
        records.append({
            'function': key, 'start': start, 'end': start + len(body), 'bytes': len(body), 'component': 'node-runtime',
            'source_offset': len(bodies), 'raw_equal_bytes': LINK.compare(body, native, rows)['raw_equal_bytes'],
            'compared_code_bytes': len(body) - len(masked), 'source_body_sha256': LINK.sha(body),
            'target_body_sha256': LINK.sha(native), 'relocations': rows})
        bodies += body
    return bodies, {'schema_version': 1, 'issue': 3927, 'target': {'path': LINK.BASE.TARGET, 'sha256': LINK.BASE.TARGET_SHA},
                    'records': records, 'operands': operands}


def register(document):
    """Put the rows in their shard and the evidence digests in the index."""
    evidence = f'{REL}/records.json'
    for w in LINK.BASE.load_registry(ROOT)['windows']:
        for record in document['records']:
            require(w['target'] != 'node115' or w['evidence'] == evidence
                    or w['end'] <= record['start'] or w['start'] >= record['end'], 'Window overlap')
    shard, index = ROOT / 'research/byte-windows/fp-node-runtime.json', ROOT / 'research/byte-windows.json'
    for path in (shard, index):
        raw = path.read_text()
        value = json.loads(raw)
        if path == shard:
            value['windows'] = [w for w in value['windows'] if w['evidence'] != evidence] + [{
                'id': f"node115-fp-gossip-config-{r['function']}-{r['start']:x}",
                'label': f"{LINK.FUNCTIONS[r['function']][1]} ({r['start']:#x})",
                'component': 'node-runtime', 'target': 'node115', 'start': r['start'], 'end': r['end'],
                'target_body_sha256': r['target_body_sha256'],
                'source': {'path': f'{REL}/rebuilt.bin', 'encoding': 'binary', 'offset': r['source_offset'],
                           'body_sha256': r['source_body_sha256']},
                'source_kind': 'first-party clean-room rebuild',
                'boundary_basis': 'Complete FDE equal to the compiler function outside its relocation fields',
                'evidence': evidence, 'relocations': {'path': evidence, 'pointer': ['records', i, 'relocations']}}
                for i, r in enumerate(document['records'])]
        else:
            for name in ('rebuilt.bin', 'records.json'):
                value['evidence_sha256'][f'{REL}/{name}'] = LINK.sha((PACKET / name).read_bytes())
        path.write_text(json.dumps(value, separators=(',', ':'), ensure_ascii=False, sort_keys=True) + ('\n' if raw.endswith('\n') else ''))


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
        require((PACKET / 'compiled.json').read_bytes() == fresh, 'Fresh compiler function differs')
    body, document = build(json.loads((PACKET / 'compiled.json').read_bytes()))
    if args.write:
        (PACKET / 'rebuilt.bin').write_bytes(body)
        (PACKET / 'records.json').write_bytes(encode(document))
    require((PACKET / 'rebuilt.bin').read_bytes() == body
            and (PACKET / 'records.json').read_bytes() == encode(document), 'Committed evidence differs')
    if args.register:
        register(document)
    for record in document['records']:
        print(json.dumps({k: v for k, v in record.items() if k != 'relocations'}, sort_keys=True))


if __name__ == '__main__':
    main()
