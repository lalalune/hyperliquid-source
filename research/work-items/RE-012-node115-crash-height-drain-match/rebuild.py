#!/usr/bin/env python3
"""Compare the drain of the pending crash height record with node #115.

Operand checks are those of the checkpoint worker packet. This file supplies the
function and what its operands must be.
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
START = 0x5a8b130
LINK.FUNCTIONS = {'drain': (START, 'Drain of the pending crash height record, node/src/node.rs:488', 'node-runtime', None)}
LINK.OWN = {}
# The record's serializer, writer and drops are stand-ins. They are bound by address only.
LINK.NAMED = {
    '3ext5timed': 0x4f0e990, 'AbciRecord$u20$as$u20$serde_core..ser..Serialize$GT$9serialize': 0x4d6d740,
    '3ext4Sink5write': 0x595a6b0, 'drop_in_place$LT$hl..node..AbciRecord$GT$': 0x5a50880,
    'drop_in_place$LT$hl..node..Block$GT$': 0x5a50310, 'drop_in_place$LT$std..io..error..Error$GT$': 0x5a4b8f0}
LINK.IMPORTS = {name: name for name in ('_rjem_malloc', '_rjem_sdallocx', '7raw_vec12handle_error', 'panic_in_cleanup')}


def extract(directory):
    _, data = LINK.load(directory)
    found = [(f[0], f[1], [(r[0] - f[3], *r[1:]) for r in sorted(f[2], key=lambda r: r[0])])
             for path in sorted(Path(directory).glob('target/release/deps/hl-*.rcgu.o'))
             for f in LINK.object_functions(path) if '4Node11drain_crash' in f[0]]
    require(len(found) == 1, 'Expected one drain')
    return LINK.describe({'drain': found[0]}, data)


def labels_of():
    return {w['start']: w['label'] for w in LINK.BASE.load_registry(ROOT)['windows']}


def build(compiled):
    data = (ROOT / LINK.BASE.TARGET).read_bytes()
    require(LINK.sha(data) == LINK.BASE.TARGET_SHA, 'Target SHA-256 mismatch')
    elf, function = LINK.Elf(data), compiled['drain']
    require(LINK.masked_matches(elf, function) == [START], 'The drain is not the only equal FDE')
    operands = LINK.check_operands(elf, labels_of(), compiled)
    rows = [{k: r[k] for k in ('offset', 'kind', 'width', 'addend')} for r in function['relocations']]
    body = bytes.fromhex(function['body'])
    native = elf.read(START, len(body))
    masked = {r['offset'] + i for r in rows for i in range(4)}
    for i in set(range(len(body))) - masked:
        changed = bytearray(body)
        changed[i] ^= 1
        require(not LINK.compare(bytes(changed), native, rows)['relocation_qualified'], 'Changed code matched')
    record = {'function': 'drain', 'start': START, 'end': START + len(body), 'bytes': len(body),
              'component': 'node-runtime', 'source_offset': 0, 'raw_equal_bytes': LINK.compare(body, native, rows)['raw_equal_bytes'],
              'compared_code_bytes': len(body) - len(masked), 'source_body_sha256': LINK.sha(body),
              'target_body_sha256': LINK.sha(native), 'relocations': rows}
    return body, {'schema_version': 1, 'issue': 3927, 'target': {'path': LINK.BASE.TARGET, 'sha256': LINK.BASE.TARGET_SHA},
                  'records': [record], 'operands': operands}


def register(document):
    """Put the row in its shard and the evidence digests in the index."""
    evidence, (record,) = f'{REL}/records.json', document['records']
    for w in LINK.BASE.load_registry(ROOT)['windows']:
        require(w['target'] != 'node115' or w['evidence'] == evidence
                or w['end'] <= record['start'] or w['start'] >= record['end'], 'Window overlap')
    shard, index = ROOT / 'research/byte-windows/fp-node-runtime.json', ROOT / 'research/byte-windows.json'
    for path in (shard, index):
        raw = path.read_text(encoding="utf-8")
        value = json.loads(raw)
        if path == shard:
            value['windows'] = [w for w in value['windows'] if w['evidence'] != evidence] + [{
                'id': f'node115-fp-crash-height-drain-{START:x}', 'label': f"{LINK.FUNCTIONS['drain'][1]} ({START:#x})",
                'component': 'node-runtime', 'target': 'node115', 'start': record['start'], 'end': record['end'],
                'target_body_sha256': record['target_body_sha256'],
                'source': {'path': f'{REL}/rebuilt.bin', 'encoding': 'binary', 'offset': 0,
                           'body_sha256': record['source_body_sha256']},
                'source_kind': 'first-party clean-room rebuild',
                'boundary_basis': 'Complete FDE equal to the compiler function outside its relocation fields',
                'evidence': evidence, 'relocations': {'path': evidence, 'pointer': ['records', 0, 'relocations']}}]
        else:
            for name in ('rebuilt.bin', 'records.json'):
                value['evidence_sha256'][f'{REL}/{name}'] = LINK.sha((PACKET / name).read_bytes())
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
        require((PACKET / 'compiled.json').read_bytes() == fresh, 'Fresh compiler function differs')
    body, document = build(json.loads((PACKET / 'compiled.json').read_bytes()))
    if args.write:
        (PACKET / 'rebuilt.bin').write_bytes(body)
        (PACKET / 'records.json').write_bytes(encode(document))
    require((PACKET / 'rebuilt.bin').read_bytes() == body
            and (PACKET / 'records.json').read_bytes() == encode(document), 'Committed evidence differs')
    if args.register:
        register(document)
    print(json.dumps({k: v for k, v in document['records'][0].items() if k != 'relocations'}))


if __name__ == '__main__':
    main()
