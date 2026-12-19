"""RE-012 #3927. Three nested async drops and their Tokio timeout paths."""
import argparse
import json
import sys
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / 'RE-012-node115-node-time-lock-directory/listing'))
from listing import RESUME, c, controls, digest, operands, reject, require, symbol

WINDOW_PREFIX = 'node115-nested-timeout-'
WRAPPERS = ('inner', 'middle', 'outer')
ROLES = (*WRAPPERS, 'timeout', 'sleep', 'timer', 'handle', 'work')
GROUPS = [
    (0x2aacbf0, 0x2aac9d0, 0x2ac95b0, 0x2aa3f90, 0x2a9e950, 0x2abc7e0, 0x2ab7550, 0x2a9d0a0),
    (0x2c944c0, 0x2c94450, 0x2cac380, 0x2c8f3f0, 0x2c8b730, 0x2ca0790, 0x2c9bdc0, 0x2c8a330),
    (0x5a48950, 0x5a48720, 0x5a5cdc0, 0x5a44990, 0x5a423a0, 0x5a52490, 0x5a4f0e0, 0x5a41000),
]
PARENTS = [
    (0x2ae0100, {0x2ad7140: 1, 0x2adce40: 1, 0x2ae0920: 1}),
    (0x2cb1eb0, {0x2cc1120: 2}),
    (0x5a6a640, {0x5a82670: 2}),
]
LENGTHS = dict(zip(ROLES[:-1], [68, 97, 104, 124, 96, 136, 43], strict=True))
SLOTS = {
    'arc1': (0x64dfdc8, 0x5ce8da0, '9drop_slow'),
    'arc0': (0x64dfdb8, 0x5ce86d0, '9drop_slow'),
    'panic': (0x64df4c0, 0x1680cab, 'panic_in_cleanup'),
    'entry': (0x64dfe40, 0x5ceafd0, 'TimerEntry$GT$4drop'),
}
# Roles in increasing object relocation offset order.
LINKS = {
    'inner': 'timeout work resume',
    'middle': 'work work timeout resume',
    'outer': 'work work timeout resume',
    'timeout': 'work arc1 arc0 timer timer panic sleep resume panic',
    'sleep': 'arc1 arc0 timer timer resume panic',
    'timer': 'entry arc1 arc0 handle resume panic',
    'handle': 'arc1 arc0',
}


def callers(m, frames):
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    rows = {}
    for group, (poll, outer) in zip(GROUPS, PARENTS, strict=True):
        inner, middle, wrapper, timeout, *_, work = group
        for va in (poll, *outer):
            raw = m.read(va, frames[va]['end'] - va)
            ins = list(md.disasm(raw, va))
            require(sum(i.size for i in ins) == len(raw), 'caller decode')
            edges = {}
            for k, i in enumerate(ins):
                if i.bytes[0] != 0xe8 or int(i.op_str, 16) not in group:
                    continue
                edges[i.address] = dict(target=int(i.op_str, 16), start=ins[k-2].address,
                                        bytes=raw[ins[k-2].address-va:i.address+5-va].hex())
            dst = [e['target'] for e in edges.values()]
            if va == poll:
                require(dst.count(inner) == dst.count(middle) == 1 and
                        dst.index(inner) < dst.index(middle) and work in dst and timeout in dst,
                        'poll cleanup order and helper identity')
                site = next(k for k, e in edges.items() if e['target'] == inner)
                require(m.read(site-12, 7).hex() == 'c6837a0d000002', 'poison inner')
            else:
                require(dst.count(wrapper) == outer[va], 'outer references')
            rows[va] = dict(edges=edges, frame=frames[va], sha256=digest(raw))
    return rows


class Unit:
    def __init__(self, path):
        self.path = path

    def glob(self, _):
        return [self.path]


def compare(folder, m, eh, frames):
    o = c.Objects(Unit(folder/'direct.o'))
    bad = c.Objects(Unit(folder/'local.o'))
    names = dict(resume='_Unwind_Resume')
    negative = {}
    for role in WRAPPERS:
        part = 'nested..' + role + '..'
        names[role] = o.find('drop_in_place', part)
        _, _, body = bad.text(bad.find('drop_in_place', part))
        require(len(body) == LENGTHS[role]+4, 'named timeout negative')
        negative[role] = body.hex()
    for role, part in [('timeout', 'timeout..Timeout'), ('sleep', 'sleep..Sleep'),
                       ('timer', 'Option$LT$tokio..runtime..Timer'), ('handle', 'scheduler..Handle'),
                       ('work', 'place$LT$nested..Work')]:
        names[role] = o.find('drop_in_place', part)
    records, bodies, offsets = [], bytearray(), {}
    for index, group in enumerate(GROUPS):
        addresses = dict(zip(ROLES, group, strict=True), resume=RESUME)
        addresses.update({key: data[0] for key, data in SLOTS.items()})
        for role, length in LENGTHS.items():
            va = addresses[role]
            e, idx, code = o.text(names[role])
            native = m.read(va, length)
            refs, links = operands(native, va), o.links(e, idx)
            require(len(code) == length and refs.keys() == links.keys(), 'extent and fields ' + role)
            controls(code, va, refs, native)
            edges, relocs = [], []
            for p, key in zip(sorted(links), LINKS[role].split(), strict=True):
                kind, add, s = links[p]
                label = symbol(e, s)
                require(add == -4 and refs[p] == addresses[key], 'placement ' + key)
                if key in SLOTS:
                    slot, target, fragment = SLOTS[key]
                    require(kind == 9 and fragment in label and m.relative[slot] == target, key)
                else:
                    require(kind == 4, 'direct transfer')
                require(names.setdefault(key, label) == label, 'symbol binding ' + key)
                edges.append([p, key, label, refs[p]])
                relocs.append(dict(offset=p, width=4, kind=kind, addend=add))
            if role in WRAPPERS:
                other = dict(zip(ROLES, GROUPS[(index+1) % 3], strict=True))
                swapped = [(p, other.get(key, dst)) for p, key, _, dst in edges]
                reject(lambda: c.place(code, va, swapped, native))
            if role not in offsets:
                offsets[role] = len(bodies)
                bodies.extend(code)
            records.append(dict(start=va, end=va+length, role=role, symbol=names[role], edges=edges,
                                source_offset=offsets[role], source_body_sha256=digest(code),
                                target=native.hex(), target_body_sha256=digest(native),
                                relocations=relocs, raw_equal=sum(x == y for x,y in zip(native, code)),
                                unwind=c.metadata(o, e, idx, code, m, eh, frames, va)))
    require(names['arc1'] != names['arc0'], 'distinct Arc slow paths')
    _, _, work = o.text(names['work'])
    open_work = dict(source=work.hex(), symbol=names['work'], targets=[])
    for group in GROUPS:
        va = group[-1]
        size = frames[va]['end']-va
        require(size != len(work), 'opaque operation')
        open_work['targets'].append(dict(frame=frames[va], target=m.read(va, size).hex()))
    return dict(records=records, negative=negative, work=open_work), bytes(bodies)


def main():
    cli = argparse.ArgumentParser()
    cli.add_argument('first', type=Path)
    cli.add_argument('second', type=Path)
    cli.add_argument('--write', action='store_true')
    args = cli.parse_args()
    require(args.first.resolve() != args.second.resolve(), 'distinct builds')
    m = c.exits.arg.count.rep.readers.Image()
    sha = digest(m.data)
    require(sha == c.exits.v.LINK.BASE.TARGET_SHA, 'node #115')
    eh = c.ELFFile(c.BytesIO(m.data)).get_section_by_name('.eh_frame')
    _, entries = c.exits.arg.count.output.pool.counter.eh_frame_records(m.data)
    frames = {r['start']: r for r in entries}
    for group in GROUPS:
        for va, length in zip(group[:-1], LENGTHS.values(), strict=True):
            rows = [r for r in entries if r['start'] < va+length and r['end'] > va]
            require(rows == [frames[va]] and frames[va]['end'] == va+length, 'complete FDE')
    doc, bodies = compare(args.first, m, eh, frames)
    require((doc, bodies) == compare(args.second, m, eh, frames), 'repeatability')
    doc.update(target_sha256=sha, callers=callers(m, frames),
               slots={slot: m.relative[slot] for slot, _, _ in SLOTS.values()})
    raw = (json.dumps(doc, sort_keys=True, separators=(',', ':')) + '\n').encode()
    print('RE-012 #3927 Linux x86-64 node #115', sha)
    for name, data in [('census.json', raw), ('bodies.bin', bodies)]:
        if args.write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, 'replay ' + name)
        print(name, digest(data))
    for row in doc['records']:
        print(hex(row['start']), row['role'], 'raw equal', row['raw_equal'],
              'fields', len(row['edges']), 'placed', row['end']-row['start'])
    print('local lengths', {k: len(v)//2 for k,v in doc['negative'].items()})
    print('opaque work lengths', len(doc['work']['source'])//2,
          [len(t['target'])//2 for t in doc['work']['targets']])


if __name__ == '__main__':
    main()


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT)
    code, evidence = [str(base / name) for name in ('bodies.bin', 'census.json')]
    windows = []
    for index, row in enumerate(records):
        role = row['role']
        if role not in WRAPPERS:
            continue
        va, size = row['start'], LENGTHS[role]
        require(row['end'] == va+size and len(row['relocations']) == len(LINKS[role].split()),
                'wrapper bounds')
        windows.append(dict(
            id=WINDOW_PREFIX + format(va, 'x'),
            label=f'Nested timeout {role} future drop ({va:#x})',
            component='node-runtime', target='node115', start=va, end=va+size,
            target_body_sha256=row['target_body_sha256'],
            source=dict(path=code, offset=row['source_offset'], length=size, encoding='binary',
                        body_sha256=row['source_body_sha256']),
            source_kind='first-party clean-room rebuild',
            boundary_basis='Full #115 FDE, matching STT_FUNC, decoded CFI and exception table',
            evidence=evidence, relocations=dict(path=evidence, pointer=['records', index, 'relocations'])))
    require([w['start'] for w in windows] == [va for group in GROUPS for va in group[:3]],
            'only nine wrapper FDEs')
    return dict(windows=windows, evidence_sha256={code: bodies_sha, evidence: census_sha})
