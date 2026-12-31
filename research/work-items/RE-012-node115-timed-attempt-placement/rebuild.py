"""Place the timed attempt and its sampler from a build of the constructor packet.

`rebuild.py DIR` reads the objects that the constructor packet's build.sh left under DIR.
"""
import argparse
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-012-node115-registry-keys'))
sys.path.insert(0, str(HERE))
from replay import Units, stable
import gate as g

NAMES = {'attempt': '7Profile13timed_acquire17h', 'sampler': '13sample_one_in17h'}
ROLES = {'13sample_one_in': 'sampler', '14semaphore_slot': 'insert', '_Unwind_Resume': 'unwind',
         '3utc3Utc3now': 'clock', '8RawMutex9lock_slow': 'lock', '9FlushGate4tick': 'gate',
         '14THREAD_RNG_KEY': 'thread_local', 'RESEEDING_RNG_FORK_COUNTER': 'counter', 'anon.': 'location'}


def describe(units, func):
    obj, _, sec, code = func
    out, pairs = [], []
    for off, kind, add, sym in obj.rela(sec):
        name = stable(sym[0])
        role = next((v for k, v in ROLES.items() if k in sym[0]), 'function')
        row = dict(offset=off, kind=kind, addend=add, symbol=name.split('.llvm')[0], role=role)
        if name.startswith('.LCPI'):
            owner, section, pos = units.data(obj, sym)
            opcode = code[off-4:off] if code[off-4] in (0x66, 0xf2) else code[off-3:off]
            width = 8 if opcode[0] == 0xf2 or opcode[-2] == 0x2e else 16  # scalar or packed
            row.update(role='constant', opcode=opcode.hex(), data=owner.data[section][pos:pos+width].hex())
        elif role in ('sampler', 'function'):
            child = units.func(obj, sym)
            body = child[3]
            if role == 'sampler':
                end = body.index(bytes.fromhex('4885d20f94c0'))+6  # test rdx, rdx; sete al
                row.update(tail=body[end-19:end].hex())
            else:
                if 'panic_access_error' in name:
                    row['role'] = 'failure'
                if 'OwnedSemaphorePermit' in name:
                    pairs.append((name, row))
                row.update(callee_size=len(body), callee=body.hex(),
                           callee_relocations=[r[0] for r in child[0].rela(child[2])])
        out.append(row)
    if pairs:
        for (_, row), role in zip(sorted(pairs, key=lambda p: p[0]), g.ORDER, strict=True):
            row['role'] = role
    return out


def run(directory):
    node, windows = g.Node(), g.registry()
    units = Units(directory, 'ip-semaphore-constructor')
    records, raw, linked = [], b'', b''
    totals = dict(bytes=0, unlinked=0, linked=0, fields=0)
    for name, (start, size) in g.WINDOWS.items():
        symbol, = (n for n in units.all if n.startswith('_ZN') and NAMES[name] in n)
        func = units.func(None, (symbol, '', 0, 0, 0))
        body, target = func[3], node.read(start, size)
        g.require(len(body) == size, f'{name} extent {len(body)}')
        rel = describe(units, func)
        where = g.predict(node, g.outside(windows, name), rel, g.Peers(node, name))
        image = g.image(body, start, rel, where)
        g.require(image == target, f'{name} differs {[hex(i) for i in range(size) if image[i] != target[i]]}')
        records.append(dict(name=name, start=start, end=start+size, offset=len(raw), symbol=stable(symbol),
                            source_sha256=g.sha(body), linked_sha256=g.sha(image), target_sha256=g.sha(target),
                            source_relocations=rel, placements=where, relocations=[]))
        raw, linked = raw+body, linked+image
        for key, n in dict(bytes=size, unlinked=sum(a == b for a, b in zip(body, target)),
                           linked=size, fields=len(rel)).items():
            totals[key] += n
    return dict(target_sha256=g.SHA256, totals=totals, records=records), raw, linked


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    report, raw, linked = run(args.directory.resolve())
    for name, data in [('records.json', (json.dumps(report, indent=1, sort_keys=True)+'\n').encode()),
                       ('unlinked-code.bin', raw), ('linked-code.bin', linked)]:
        if args.write:
            (HERE/name).write_bytes(data)
        else:
            g.require((HERE/name).read_bytes() == data, name+' changed')
    print(g.check())
