#!/usr/bin/env python3
"""Recheck the two PerpMeta readers with the shared census checker (RE-008-alt-state-decoders/census.py).

replay.py --write DEPS       compare fresh objects, write bodies.bin and census.json
replay.py --shard FILE       write the registry shard rows of this packet to FILE
replay.py --verify [DEPS]    recheck the saved packet, optionally against fresh objects
"""
import importlib.util, json, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'tools/byte_progress.py').is_file())
SPEC = importlib.util.spec_from_file_location('state_census', ROOT / 'research/work-items/RE-008-alt-state-decoders/census.py')
census = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(census)
census.HERE = HERE
STARTS = {int(a, 16) for a in json.loads((HERE / 'plan.json').read_text(encoding="utf-8"))['starts']}
ALL = census.candidates
census.candidates = lambda t, d, crate: {a: rows for a, rows in ALL(t, d, crate).items() if a in STARTS}

EXPECTING = census.expecting


def expecting(t, at):
    """Also resolve a plain `&str` constant (as RE-010-i3919-exchange-state-readers does): the length error names the record there."""
    text, size = t.rel.get(at), int.from_bytes(t.read(at + 8, 8), 'little')
    if text is not None and text not in t.fde and 0 < size < 200 and t.read(text, size).isascii():
        return [t.read(text, size)]
    return EXPECTING(t, at)


census.expecting = expecting


def shard(path):
    plan, doc, rel = json.loads((HERE / 'plan.json').read_text(encoding="utf-8")), json.loads((HERE / 'census.json').read_text(encoding="utf-8")), HERE.relative_to(ROOT).as_posix()
    rows = [{'id': f"{plan['prefix']}{w['start']:x}", 'target': 'node115', 'component': w['component'],
             'label': f"{'JSON' if 'serde_json' in w['symbol'] else 'MessagePack bytes'} reader of PerpMeta, second code copy (0x{w['start']:x})",
             'source_kind': 'first-party clean-room rebuild', 'start': w['start'], 'end': w['end'],
             'target_body_sha256': w['target_body_sha256'], 'evidence': rel + '/census.json',
             'boundary_basis': 'Complete #115 .eh_frame FDE and post-ThinLTO STT_FUNC of equal length',
             'source': {'path': rel + '/bodies.bin', 'encoding': 'binary', 'offset': w['offset'], 'length': w['end'] - w['start'],
                        'body_sha256': w['body_sha256']},
             'relocations': {'path': rel + '/census.json', 'pointer': ['windows', i, 'relocations']}} for i, w in enumerate(doc['windows'])]
    old = [w for w in json.loads(path.read_text(encoding="utf-8"))['windows'] if not w['id'].startswith(plan['prefix'])] if path.exists() else []
    path.write_text(json.dumps({'schema_version': 1, 'windows': sorted(old + rows, key=lambda w: w['start'])}, separators=(',', ':')) + '\n', encoding="utf-8")


def main(argv):
    mode, rest = argv[0], argv[1:]
    if mode == '--write':
        census.write(rest[0])
    elif mode == '--shard':
        shard(Path(rest[0]))
    elif mode == '--verify':
        doc = census.verify(rest[0] if rest else None)
        for w in doc['windows']:
            print(hex(w['start']), w['end'] - w['start'], 'bytes', w['raw_equal_bytes'], 'raw-equal', len(w['relocations']), 'relocations',
                  '0 differing bytes outside them; operands', w['operands'])
        print('verified', doc['windows_total'], 'windows', doc['bytes_total'], 'bytes', doc['raw_equal_bytes'], 'raw-equal',
              'against fresh objects' if rest else 'from the saved packet')
    else:
        raise SystemExit(__doc__)


if __name__ == '__main__':
    main(sys.argv[1:] or [''])
