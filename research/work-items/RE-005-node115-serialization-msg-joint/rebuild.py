"""Check the three #115 decoders and their actual symbol edges in one ThinLTO build."""
import argparse
import json
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]


def packet(name):
    return runpy.run_path(str(HERE.parent / ('RE-005-node115-serialization-' + name) / 'rebuild.py'))


msg, beat, pair = map(packet, ('msg', 'signed-heartbeat', 'signed-pair'))
check, sha = msg['check'], msg['sha']
children = {beat['VA']: beat, pair['VA']: pair}
keys = {beat['VA']: '7message', pair['VA']: '4pair'}
edges = [(kind, keys.get(dest, key), dest) for kind, key, dest in msg['EDGES']]


def build(rooted=True):
    src = (HERE / 'joint.rs').read_text(encoding="utf-8")
    if not rooted:
        src = '\n'.join(line for line in src.splitlines()
                        if 'black_box(pair::' not in line and 'black_box(message::' not in line)
    fork = msg['library']() + '\n' + (beat['HERE'] / 'signed.rs').read_text(encoding="utf-8")
    return msg['build'](source=src, fork=fork)


def bind(funcs, refs):
    result = {}
    for r, (_, _, dest) in zip(refs, edges, strict=True):
        if dest in children:
            name = r['symbol'].removeprefix('.text.')
            (callee,) = [f for f in funcs if f[2] == name]
            check(keys[dest] in name and (msg['VA'] + r['offset'] - 1) ==
                  children[dest]['SITE'], 'wrong signed payload')
            result[dest] = callee
    check(result.keys() == children.keys(), 'missing signed edge')
    return result


def measure(target):
    built = build()
    funcs, obj, idx, _ = built
    refs = list(msg['bundle']['relocations'](obj, idx))
    actual = bind(funcs, refs)
    reject_swapped(funcs, [dict(r) for r in refs])
    packets = [(msg, msg['measure'](target, built, edges))]
    for va, reader in children.items():
        packets.append((reader, reader['measure'](target, (funcs, *actual[va]))))
    results = []
    for reader, (rec, body) in packets:
        row, = rec['rows']
        check(body == (reader['HERE'] / 'bodies.bin').read_bytes(), 'standalone object drift')
        if reader is not msg:
            flow = packets[0][1][0]['helpers'][row['start']]['flow']
            check(flow['source_paths'] == rec['source_paths'] == rec['target_paths'], 'path drift')
        keys_to_keep = ('start', 'symbol', 'fde', 'size', 'source_sha256', 'target_sha256',
                        'raw_equal_bytes', 'equal_non_relocation_bytes', 'relocations')
        result = {k: row[k] for k in keys_to_keep}
        result.update(unwind=rec['unwind'], caller=rec['caller'])
        results.append(result)
    return dict(target=packets[0][1][0]['target'], rows=results,
                dispatch=packets[0][1][0]['dispatch'])


def controls(target, record):
    check(record == measure(target), 'repeat build drift')
    funcs, obj, idx, _ = build(False)
    refs = list(msg['bundle']['relocations'](obj, idx))
    check(obj.section(idx) == (msg['HERE'] / 'bodies.bin').read_bytes(), 'caller control')
    unrooted = bind(funcs, refs)
    sizes = [len(ob.section(i)) for ob, i, _ in unrooted.values()]
    check(sizes == [1070, 1083], 'callee control')
    print('Without payload roots the caller still matches, payload lengths', sizes)
    print("Repeated build agrees, exchanged payload symbols rejected")


def reject_swapped(funcs, refs):
    # Change only symbol identities. The raw unlinked bytes remain unchanged.
    refs[14]['symbol'], refs[15]['symbol'] = refs[15]['symbol'], refs[14]['symbol']
    try:
        bind(funcs, refs)
    except ValueError as e:
        check(str(e) == 'wrong signed payload', 'unexpected control failure')
    else:
        raise AssertionError('accepted exchanged callee symbols')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    data = (ROOT / msg['TARGET']).read_bytes()
    check(sha(data) == msg['SHA'], 'node digest')
    print('RE-005 node #115', sha(data))
    t = msg['frame']['Target'](data)
    record = measure(t)
    for row in record['rows']:
        print(row['start'], row['size'], 'raw', row['raw_equal_bytes'], 'outside',
              row['equal_non_relocation_bytes'], 'CFA', row['unwind']['cfa_bytes'])
    controls(t, record)
    text = json.dumps(record, indent=2) + '\n'
    path = HERE / 'records.json'
    if args.write:
        path.write_text(text, encoding="utf-8")
    check(path.read_text(encoding="utf-8") == text, 'joint record drift')


if __name__ == '__main__':
    main()
