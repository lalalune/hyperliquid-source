"""RE-012 #3927. Follow a five-level deadline into the suspended exchange."""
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

WINDOW_PREFIX = 'node115-gossip-exchange-'
NEW = {0x5a3da50: 'request', 0x5a44390: 'gossip'}
SLOTS = dict(prior['SLOTS'], free=(0x64df4a0, 0x635de30, '_rjem_sdallocx'))
CHAIN = dict(prior['LINKS'], work='header write dial free payload free free stream free free stream panic free resume',
             header='arc1 arc0 timer timer panic resume', payload='arc1 arc0 timer timer panic resume',
             request='work work timeout resume', gossip='work work timeout resume')
CHAIN.update(chunk=CHAIN['header'], write='chunk free free resume free free resume',
             stream='poll close registration traffic traffic compression compression close '
                    'registration traffic traffic compression compression resume panic panic')
LENGTHS = dict(prior['LENGTHS'], write=160, stream=184, chunk=141, work=455, header=141, payload=141, request=113, gossip=125)
EXTRA = ('header', 'payload', 'write', 'dial', 'stream')
GROUPS = [
    prior['GROUPS'][0] + (0x2aaa0e0, 0x2aa8ca0, 0x2ac5520, 0x2aaece0, 0x2ab9750),
    prior['GROUPS'][2] + (0x5a47120, 0x5a462f0, 0x5a59590, 0x5a4aa40, 0x5a50650),
]


def locate(o):
    names = {'resume': '_Unwind_Resume'}
    for key in ('inner', 'middle', 'outer', 'request', 'gossip', 'dial'):
        names[key] = o.find('drop_in_place$LT$deadline_exchange..' + key)
    for key, part in [('work', 'place$LT$deadline_exchange..exchange..$u7b$$u7b$closure$u7d$$u7d$$GT$'),
                      ('timeout', 'timeout..Timeout$LT$deadline_exchange..exchange'),
                      ('timer', 'Option$LT$tokio..runtime..Timer'), ('handle', 'scheduler..Handle'),
                      ('header', 'transfer$LT$$LP$u32'), ('payload', 'transfer$LT$usize'),
                      ('stream', 'place$LT$net_utils..tcp..asynchronous..Stream$GT$'), ('write', 'place$LT$net_utils..tcp..asynchronous..Stream..write_body..')]:
        names[key] = o.find('drop_in_place', part)
    e, idx, _ = o.text(names['timeout'])
    names['sleep'] = symbol(e, o.links(e, idx)[106][2])
    require('timeout..Timeout' in names['sleep'], 'merged timeout cleanup')
    return names


def compare(folder, m, eh, frames):
    before = c.Objects(prior['Unit'](folder/'direct.o'))
    old_names = locate(before)
    folder = folder/'eight'
    o = c.Objects(prior['Unit'](folder/'direct.o'))
    wider = c.Objects(prior['Unit'](folder/'wider.o'))
    names = locate(o)
    for key, part in [('chunk', 'transfer$LT$$LP$$RP$'), ('traffic', 'asynchronous..Traffic$GT$'),
                      ('registration', 'registration..Registration$GT$'),
                      ('compression', 'asynchronous..Compression$GT$')]:
        names[key] = o.find('drop_in_place',part)
    _, _, altered = wider.text(locate(wider)['work'])
    _, _, base = o.text(names['work'])
    require(len(base) == len(altered) == 455 and
            [i for i in range(455) if base[i] != altered[i]] == [39], 'wider read tag')
    records, bodies, offsets, unequal = [], bytearray(), {}, []
    for index, group in enumerate(GROUPS):
        addresses = dict(zip((*prior['ROLES'], *EXTRA), group, strict=True), resume=RESUME)
        addresses.update({key: data[0] for key, data in SLOTS.items()})
        extra = [(0x2aaa460,0x26ead80,0x2abbe70,0x2abc8b0,0x2ab8d80),
                 (0x5a47700,0x4ee5320,0x5a518e0,0x5a52520,0x5a4fb70)]
        addresses.update(zip(('chunk','poll','registration','traffic','compression'),extra[index],strict=True))
        addresses['close'] = 0x64dfe78
        roles = ['write','stream','chunk','inner','middle','outer','timeout','sleep','handle','work','header','payload']
        if index:
            addresses.update({role: va for va, role in NEW.items()})
            roles.extend(NEW.values())
        for role in roles:
            va, length = addresses[role], LENGTHS[role]
            e, idx, code = o.text(names[role])
            native = m.read(va, length)
            refs, links = operands(native, va), o.links(e, idx)
            require(len(code) == length and refs.keys() == links.keys(), 'extent and fields ' + role)
            controls(code, va, refs, native)
            edges, relocs = [], []
            for p, key in zip(sorted(links), CHAIN[role].split(), strict=True):
                kind, add, s = links[p]
                label = symbol(e, s)
                require(add == -4 and refs[p] == addresses[key], 'placement ' + key)
                if key == 'close':
                    require(kind == 9 and label == 'close', 'close binding')
                elif key in SLOTS:
                    slot, target, fragment = SLOTS[key]
                    require(kind == 9 and fragment in label and m.relative[slot] == target, key)
                else:
                    require(kind == 4, 'direct transfer')
                    if key == 'poll':
                        require('PollEvented' in label and '4drop' in label, 'socket deregistration')
                require(names.setdefault(key, label) == label, 'symbol binding ' + key)
                edges.append([p, key, label, refs[p]])
                relocs.append(dict(offset=p, width=4, kind=kind, addend=add))
            if role == 'work':
                reject(lambda: c.place(altered, va, refs.items(), native))
                swapped = {**refs, 83: refs[223], 223: refs[83]}
                reject(lambda: c.place(code, va, swapped.items(), native))
            if role in NEW.values():
                swapped = [(p, GROUPS[0][7] if key == 'work' else dst) for p,key,_,dst in edges]
                reject(lambda: c.place(code, va, swapped, native))
            if role not in offsets:
                offsets[role] = len(bodies)
                bodies.extend(code)
            records.append(dict(start=va, end=va+length, role=role, symbol=names[role], edges=edges,
                                source_offset=offsets[role], source_body_sha256=digest(code),
                                target=native.hex(), target_body_sha256=digest(native),
                                relocations=relocs, raw_equal=sum(x == y for x,y in zip(native, code)),
                                unwind=c.metadata(o, e, idx, code, m, eh, frames, va)))
        for role in ('timer', 'dial', 'write', 'stream', 'work'):
            if role == 'work' and index:
                continue
            va = addresses[role] if role != 'work' else 0x2c8a330
            if role in ('stream','write'):
                _, _, code = before.text(old_names[role])
                bind = old_names[role]
            else:
                _, _, code = o.text(names[role])
                bind = names[role]
            length = frames[va]['end']-va
            require(length != len(code), 'unmatched ' + role)
            unequal.append(dict(role=role, symbol=bind, source=code.hex(),
                                target=m.read(va, length).hex(), frame=frames[va]))
    require(names['arc0'] != names['arc1'], 'Arc binding')
    return dict(records=records, wider=altered.hex(), unequal=unequal), bytes(bodies)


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
    rel = elf.get_section_by_name('.rela.dyn')
    slot, = [r for r in rel.iter_relocations() if r['r_offset'] == 0x64dfe78]
    require(slot['r_info_type'] == 6 and slot['r_addend'] == 0 and
            elf.get_section(rel['sh_link']).get_symbol(slot['r_info_sym']).name == 'close', 'GLOB_DAT')
    doc, bodies = compare(args.first, m, eh, frames)
    require((doc, bodies) == compare(args.second, m, eh, frames), 'repeatability')
    for row in doc['records']:
        va, end = row['start'], row['end']
        matches = [r for r in entries if r['start'] < end and r['end'] > va]
        require(matches == [frames[va]] and frames[va]['end'] == end, 'complete FDE')
    poll = 0x5a82670
    code = m.read(poll, frames[poll]['end']-poll)
    incoming = {poll+p-1: dst for p, dst in operands(code,poll).items() if dst in NEW}
    require(incoming == {0x5a8499c: 0x5a3da50, 0x5a84a17: 0x5a44390, 0x5a84a2d: 0x5a44390},
            'gossip call sites')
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
            label=f'Gossip exchange {role} future drop ({va:#x})',
            component='node-runtime', target='node115', start=va, end=va+size,
            target_body_sha256=row['target_body_sha256'],
            source=dict(path=code, offset=row['source_offset'], length=size, encoding='binary',
                        body_sha256=row['source_body_sha256']),
            source_kind='first-party clean-room rebuild',
            boundary_basis='Full #115 FDE, matching STT_FUNC, decoded CFI and exception table',
            evidence=evidence, relocations=dict(path=evidence, pointer=['records', index, 'relocations'])))
    require([w['start'] for w in windows] == list(NEW),
            'only two gossip FDEs')
    return dict(windows=windows, evidence_sha256={code: bodies_sha, evidence: census_sha})
