"""#3912. Verify the HIP3 deployment action identifiers on Linux x86-64 #115."""
from collections import Counter
import csv
from pathlib import Path
import runpy
import struct

BASE = Path(__file__).resolve().parents[1]
K = runpy.run_path(str(BASE/'RE-010-i3912-vote-deploy-key-readers-115/verify.py'))
close, x, SHA, require = (K[k] for k in ('close', 'x', 'SHA', 'require'))
NAMES = ('registerAsset registerAsset2 setOracle haltTrading insertMarginTable setFeeRecipient '
         'setMarginTableIds setOpenInterestCaps setFundingMultipliers setFundingInterestRates '
         'setFundingClamps setSubDeployers setMarginModes setDeployerFees disableDex '
         'setPerpAnnotation migrateDexQuoteToken star').split()


def scope():
    with (BASE/'RE-001-node115-ownership-rules/answers-round-3.tsv').open() as f:
        rows = {int(r['address'], 16): r for r in csv.DictReader(f, delimiter='\t')
                if r['type'] == 'Hip3DeployAction' and r['owner_on_main'] == 'dex-registry'
                and r['answer'] == 'yes'}
    with (BASE/'RE-007-node115-dex-registry-binary-inventory/inventory.tsv').open() as f:
        inventory = {int(r['start'], 16): r for r in csv.DictReader(f, delimiter='\t')}
    require(len(rows) == 10, 'extent count')
    for a, r in rows.items():
        d = inventory[a]
        require((r['owner_under_rules'], r['rule'], r['strength']) == ('action-wire', 'R1', 'strong')
                and (d['decision'], d['rule'], d['bytes']) == ('other:action-wire', 'R1', r['bytes']),
                'ownership review')
    return rows


def main():
    print(SHA)
    rows = scope()
    node, windows, image = close.Node(), close.registry(), x.load_image(expected=SHA)
    # The shared replay includes every spelling in KEYS as a positive or negative case.
    K['KEYS']['Hip3DeployAction'] = ','.join(NAMES)
    names = [name.encode() for name in NAMES]
    pairs = Counter()
    size = fields = slots = trials = 0
    for a, r in sorted(rows.items()):
        w = windows[a]
        ops = K['S']['compare'](node, w, r)
        jump, table = [t for k, t in ops.values() if k == 'lea']
        for i, name in enumerate(names):
            pos = table+16*i
            ptr = node.dynamic[pos][1]
            require(node.body(ptr, ptr+len(name)) == name
                    and node.body(pos+8, pos+16) == struct.pack('<Q', len(name)), 'name')
        count = max(map(len, names))-min(map(len, names))+1
        targets = struct.unpack(f'<{count}i', node.body(jump, jump+4*count))
        starts = {i.address for i in node.md.disasm(node.body(a, w['end']), a)}
        require(all(jump+off in starts for off in targets), 'jump target')
        error, = [t for k, t in ops.values() if k == 'call' and t != 0x63f0a50]
        methods = [node.dynamic[t][1] for k, t in ops.values() if k == 'indirect']
        require(methods in ([], [0x141ca00, 0x635de30, 0x635de30]), 'runtime calls')
        n = K['replay'](image, a, names, table, error, bool(methods))
        method = 'visit_bytes' if methods else 'visit_str'
        pairs[table, error] += 1 if methods else -1
        print(hex(a), method, hex(table), hex(error), w['end']-a, len(ops), n, 'cases', flush=True)
        size += w['end']-a
        fields += len(ops)
        slots += count
        trials += n
    require(len(pairs) == 5 and not any(pairs.values()), 'reader pairs')
    states = close.unwind_states(node)
    require(all(states[a] == 'equal' for a in rows), 'unwind')
    print(len(rows), 'equal frames', size, 'bytes', fields, 'fields', slots, 'slots', trials, 'cases')


if __name__ == '__main__':
    main()
