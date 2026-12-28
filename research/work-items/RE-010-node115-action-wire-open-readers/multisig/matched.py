"""RE-010 #3912. Verify the reader and its helper bindings in one four-unit build."""
import argparse
import json
from pathlib import Path

import missing
from missing import t, require

HERE = Path(__file__).resolve().parent
PACKET = HERE.parents[1] / 'RE-010-node115-multisig-payload-20f00b0'


def check_reader(node, case, raw, registered, body):
    require(registered['target_sha256'] == t.compare.SHA, 'target digest')
    root, = registered['records']
    require((case['start'], case['end']) == (root['start'], root['end']) == (t.START, t.END), 'reader range')
    require(raw == body, 'unlinked reader')
    fields = [[r['offset'], r['kind'], r['addend']] for r in root['relocations']]
    require(len(fields) == 101 and fields == [f[:3] for f in case['fields']], 'reader relocations')
    result = t.compare.judge(node.unwind, case, raw)
    require(not result['differing'] and not result['unwind_fields_that_differ'], 'reader or unwind')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--objects', required=True, type=Path)
    folder = parser.parse_args().objects
    node = t.close.Node()
    img = t.rebuild.Image(node.data)
    case, raw = t.compare.extract(node.unwind, 'multisig', folder)
    registered = json.loads((PACKET / 'records.json').read_bytes())
    check_reader(node, case, raw, registered, (PACKET / 'bodies.bin').read_bytes())
    original = (HERE / 'helpers.bin').read_bytes()
    data = json.loads((HERE / 'bindings.json').read_bytes())
    # Only the old *reference keys* move. The compiled function, fields and
    # unwind above are checked in their emitted order, without rearrangement.
    refs = {str(t.position(int(k))): value for k, value in data['refs'].items()}
    require(len(refs) == 101 and data['refs'].keys() - refs.keys() == {'4430', '4448'}, 'cleanup keys')
    proof = missing.extract(folder, node, case, raw, dict(data, refs=refs), original)
    require(proof == json.loads((HERE / 'missing.json').read_bytes()), 'missing Action object')
    missing.check(node, img, proof, data, original)
    # extract() compared every other helper with the historical object and
    # checked the actual symbol at each site. Replay their node comparisons.
    old = next(c for c, _ in t.compare.stored() if c['key'] == 'multisig')
    checked = t.bindings(node, img, old['fields'], data, original)
    require(checked[missing.TARGET][0] == refs['2072'][1], 'missing target')
    print('Linux x86-64 node #115', t.compare.SHA)
    print('Four-unit build: 0x20f00b0, 4570 bytes, 101 fields, 4166 fixed bytes and unwind equal')
    print('Same build replaces the historical 71-byte helper with 74 bytes at 0x2bd6070')
    print('20 / 21 directly referenced helper bodies equal outside fields')
    print('Remaining helper 0x2c97a00: 5009 vs 4192 bytes')


if __name__ == '__main__':
    main()
