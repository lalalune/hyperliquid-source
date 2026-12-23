"""RE-012 #3927. Check cancellation of the nested gossip_handle_rpc deadline."""
import argparse
import json
import sys
from pathlib import Path
from runpy import run_path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
prior = run_path('research/work-items/RE-012-node115-nested-timeout-drops/census.py')
sys.path.insert(0, 'research/work-items/RE-012-node115-node-time-lock-directory/listing')
from listing import RESUME, c, controls, digest, operands, reject, require, symbol

WINDOW_PREFIX = 'node115-gossip-rpc-deadline-'
# 0x5a44a10 (inner) is compared here but already registered by
# RE-001-i3929-state-three-flag, so it adds no window.
NEW = {0x5a445b0: 'middle'}
SLOTS = prior['SLOTS']
CHAIN = prior['LINKS']
LENGTHS = {key: prior['LENGTHS'][key] for key in
           ('middle', 'inner', 'timeout', 'sleep', 'timer', 'handle')}
ADDR = dict(middle=0x5a445b0, inner=0x5a44a10, timeout=0x5a41860,
            sleep=0x5a423a0, timer=0x5a52490, handle=0x5a4f0e0,
            work=0x5a5ae00, resume=RESUME)
ADDR.update({name: val[0] for name, val in SLOTS.items()})


def locate(o):
    names = {'resume': '_Unwind_Resume'}
    for key, part in [('inner', 'nested..inner..'), ('middle', 'nested..middle..'),
                      ('timeout', 'timeout..Timeout'), ('sleep', 'sleep..Sleep'),
                      ('timer', 'Option$LT$tokio..runtime..Timer'), ('handle', 'scheduler..Handle'),
                      ('work', 'place$LT$nested..Work')]:
        names[key] = o.find('drop_in_place', part)
    return names


def compare(folder, m, eh, frames):
    o = c.Objects(prior['Unit'](folder/'direct.o'))
    names = locate(o)
    short = c.Objects(prior['Unit'](folder/'short.o'))
    controls_names = locate(short)
    negative = {}
    records, bodies, unequal = [], bytearray(), []
    for role, length in LENGTHS.items():
        va = ADDR[role]
        e, idx, code = o.text(names[role])
        native = m.read(va, length)
        refs, links = operands(native, va), o.links(e, idx)
        require(len(code) == length and refs.keys() == links.keys(), 'extent and fields ' + role)
        controls(code, va, refs, native)
        edges, relocs = [], []
        for pos, key in zip(sorted(links), CHAIN[role].split(), strict=True):
            kind, add, sym = links[pos]
            label = symbol(e, sym)
            require(add == -4 and refs[pos] == ADDR[key], 'placement ' + key)
            if key in SLOTS:
                slot, target, fragment = SLOTS[key]
                require(kind == 9 and fragment in label and m.relative[slot] == target, key)
            else:
                require(kind == 4, 'direct transfer')
            require(names.setdefault(key, label) == label, 'symbol binding ' + key)
            edges.append([pos, key, label, refs[pos]])
            relocs.append(dict(offset=pos, width=4, kind=kind, addend=add))
        if va in NEW:
            _, _, altered = short.text(controls_names[role])
            reject(lambda: c.place(altered, va, refs.items(), native))
            reject(lambda: c.place(code, va, [(p, ADDR['work'] if k == 'timeout' else dst)
                                              for p, k, _, dst in edges], native))
            masked = {i for pos in refs for i in range(pos, pos+4)}
            diffs = [i for i in range(length) if i not in masked and altered[i] != native[i]] \
                if len(altered) == length else None
            require((role == 'inner' and len(altered) == 64) or
                    (role == 'middle' and len(altered) == 97 and len(diffs) == 11), 'short work control')
            negative[role] = dict(source=altered.hex(), fixed_differences=diffs)
        records.append(dict(start=va, end=va+length, role=role, symbol=names[role], edges=edges,
                            source_offset=len(bodies), source_body_sha256=digest(code),
                            target=native.hex(), target_body_sha256=digest(native),
                            relocations=relocs, raw_equal=sum(x == y for x,y in zip(native, code)),
                            unwind=c.metadata(o, e, idx, code, m, eh, frames, va)))
        bodies.extend(code)
    va = ADDR['work']
    _, _, code = o.text(names['work'])
    length = frames[va]['end'] - va
    require(len(code) != length == 531, 'opaque RPC operation')
    unequal.append(dict(role='work', symbol=names['work'], source=code.hex(),
                        target=m.read(va, length).hex(), frame=frames[va]))
    require(names['arc0'] != names['arc1'], 'Arc binding')
    return dict(records=records, short=negative, unequal=unequal), bytes(bodies)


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
    elf = c.ELFFile(c.BytesIO(m.data))
    for name in ('direct.o', 'short.o'):
        a, b = (d/name for d in (args.first,args.second))
        require(not a.samefile(b) and a.read_bytes() == b.read_bytes(), 'independent objects')
    plt = elf.get_section_by_name('.rela.plt')
    jump, = (r for r in plt.iter_relocations() if r['r_offset'] == 0x64ee178)
    stub = m.read(RESUME, 6)
    require(stub[:2] == b'\xff\x25' and RESUME+6+int.from_bytes(stub[2:],'little',signed=True) == 0x64ee178
            and jump['r_info_type'] == 7 and elf.get_section(plt['sh_link']).get_symbol(
                jump['r_info_sym']).name == '_Unwind_Resume', 'resume import')
    doc, bodies = compare(args.first, m, eh, frames)
    require((doc, bodies) == compare(args.second, m, eh, frames), 'repeatability')
    for row in doc['records']:
        va, end = row['start'], row['end']
        matches = [r for r in entries if r['start'] < end and r['end'] > va]
        require(matches == [frames[va]] and frames[va]['end'] == end, 'complete FDE')
    poll = 0x5a60a50
    require(frames[poll]['end'] == 0x5a61e38, 'RPC poll extent')
    code = m.read(poll, frames[poll]['end']-poll)
    incoming = {poll+p-1: dst for p, dst in operands(code,poll).items()
                if dst in (ADDR['middle'], ADDR['inner'], ADDR['timeout'], ADDR['work'])}
    require(incoming == {0x5a61763: 0x5a41860, 0x5a61d8f: 0x5a41860,
                         0x5a61db1: 0x5a5ae00, 0x5a61dc7: 0x5a5ae00,
                         0x5a61ddf: 0x5a44a10, 0x5a61df1: 0x5a445b0}, 'RPC cleanup edges')
    literal = m.read(0x93ab60, 17)
    require(literal == b'gossip_handle_rpc', 'RPC description')
    facts = {
        0x5a60af9: '4c8d3560a0edfa4c89b3d800000048c783e000000011000000',
        0x5a60b31: '48b8000000000000344048898350060000',
        0x5a60bb6: '488db3e8000000',
        0x5a60bcb: '488dbb88060000ba68050000ff152be9a700',
        0x5a60c00: '488d935806000040b5014889542418',
        0x5a60dff: '488dbb000c0000bad80500004c89f641ffd7',
        0x5a61dcc: 'c683d911000000c683da11000002488b7c2418',
        0x5a61de4: '488b442438c60002488b7c2458',
    }
    for pc, value in facts.items():
        require(m.read(pc, len(value)//2).hex() == value, f'poll setup or unwind at {pc:#x}')
    doc.update(arguments=facts, literal=literal.decode())
    sites = {}
    for pc, dst in incoming.items():
        require(m.read(pc,1) == b'\xe8', 'direct call')
        sites[pc] = dict(target=dst, bytes=m.read(pc,5).hex())
    doc.update(target_sha256=sha, sites=sites, caller=frames[poll], caller_sha256=digest(code),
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
    for row in doc['unequal']:
        print(hex(row['frame']['start']), row['role'], 'unequal', len(row['source'])//2, len(row['target'])//2)


if __name__ == '__main__':
    main()


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT)
    code, evidence = [str(base / name) for name in ('bodies.bin', 'census.json')]
    windows = []
    for index, row in enumerate(records):
        role = row['role']
        if row["start"] not in NEW:
            continue
        va, size = row['start'], LENGTHS[role]
        require(row['end'] == va+size and len(row['relocations']) == len(CHAIN[role].split()),
                'wrapper bounds')
        windows.append(dict(
            id=WINDOW_PREFIX + format(va, 'x'),
            label=f'Gossip RPC {role} future drop ({va:#x})',
            component='node-runtime', target='node115', start=va, end=va+size,
            target_body_sha256=row['target_body_sha256'],
            source=dict(path=code, offset=row['source_offset'], length=size, encoding='binary',
                        body_sha256=row['source_body_sha256']),
            source_kind='first-party clean-room rebuild',
            boundary_basis='Full #115 FDE, matching STT_FUNC, decoded CFI and exception table',
            evidence=evidence, relocations=dict(path=evidence, pointer=['records', index, 'relocations'])))
    require([w['start'] for w in windows] == list(NEW),
            'RPC middle wrapper only')
    return dict(windows=windows, evidence_sha256={code: bodies_sha, evidence: census_sha})
