"""RE-005 #3912. Register 0x50d0cc0 from the stored match of RE-005-node115-vote-msgpack-serializers.

register.py [BUILD]           replay that packet (with BUILD: compare a new build first) and print the record of 0x50d0cc0
register.py --write           also write the window
"""
import argparse
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PACKET = HERE.parent / 'RE-005-node115-vote-msgpack-serializers'
START, CALL, PARENT = 0x50d0cc0, 0x4d8879a, 0x4d86d80
sys.path[:0] = [str(ROOT / 'tools'), str(PACKET)]
import replay  # noqa: E402
from vaults_registry_i3925 import load, upsert_windows  # noqa: E402


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('build', nargs='?', type=Path)
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    files = PACKET / 'records.json', PACKET / 'bodies.bin'
    stored = json.loads(files[0].read_bytes())
    compiled = replay.extract(args.build) if args.build else stored['models']
    proof = replay.replay(compiled)
    replay.require(proof == stored, 'packet drift')
    record, = [r for r in proof['records'] if r['start'] == START]
    model = proof['models'][record['model']]
    body, offset = bytes.fromhex(model['body']), sum(len(m['body']) // 2 for m in proof['models'][:record['model']])
    replay.require(files[1].read_bytes()[offset:offset + len(body)] == body, 'stored body')
    # The one direct call, in the registered dispatcher of the owned Action writer.
    spec = importlib.util.spec_from_file_location('decoders', HERE.parent / 'RE-010-alt-action-deserializers/rebuild.py')
    R = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(R)
    image = R.Image(R.NODE.read_bytes())
    code = image.body(PARENT)
    sites = [PARENT + i for i in range(len(code) - 4) if code[i] == 0xe8 and image.operand(PARENT, i + 1) == START]
    replay.require(sites == [CALL] and image.ends[START] == record['end'], 'caller')
    print(f"{START:#x}..{record['end']:#x} {len(body)} bytes, {record['raw_equal']} raw, {record['outside']} outside "
          f"{len(model['fields'])} fields, all equal; LSDA {record['lsda']:#x}; target {record['sha256']} "
          f"body {replay.digest(body)}; called at {CALL:#x}")
    if not args.write:
        return
    path = lambda p: str(p.relative_to(ROOT))  # noqa: E731
    window = dict(id=f'node115-vote-msgpack-{START:x}', component='action-wire', target='node115', start=START, end=record['end'],
                  label=f'ValidatorL1VoteAction MessagePack Serialize, tagged, owned Vec writer ({START:#x})',
                  target_body_sha256=record['sha256'],
                  source=dict(path=path(files[1]), encoding='binary', offset=offset, length=len(body), body_sha256=replay.digest(body)),
                  source_kind='Independent Rust 1.95.0 on vendored serde 1.0.229 and rmp-serde 1.3.0',
                  boundary_basis='Complete #115 FDE and STT_FUNC, equal CFI and LSDA, callees and constants compared',
                  evidence=path(files[0]), relocations=dict(path=path(files[0]), pointer=['models', record['model'], 'fields']))
    hits = [w for w in load()['windows'] if w['target'] == 'node115' and w['start'] < window['end'] and w['end'] > START]
    replay.require(not hits or hits == [window], 'registered already')
    with contextlib.redirect_stdout(io.StringIO()):
        upsert_windows([window], shard='research/byte-windows/fp-action-wire.json',
                       evidence={path(p): replay.digest(p.read_bytes()) for p in files})
    print('registered 1 window')


if __name__ == '__main__':
    main()
