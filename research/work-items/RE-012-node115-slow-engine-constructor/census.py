"""RE-012 #3927. Check the slow engine transition and its unwind paths."""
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

WINDOW_PREFIX = 'node115-slow-engine-constructor-'
NEW = {0x5a08f80: 'construct'}
LENGTHS = dict(construct=322, cleanup=111)
CHAIN = dict(construct='register memcpy prepare free free memcpy cleanup shared release resume panic',
             cleanup='release shared unregister shared unregister resume panic')
SLOTS = dict(register=(0x64e80e8, 0x38c6590, 'register'),
             memcpy=(0x64df508, None, 'memcpy'), free=(0x64df4a0, 0x635de30, 'sdallocx'),
             shared=(0x64e6eb0, 0x5a8c0f0, '9drop_slow'), panic=(0x64df4c0, 0x1680cab, 'panic_in_cleanup'))
ADDR = dict(construct=0x5a08f80, cleanup=0x5a59a70, prepare=0x5a07ec0,
            release=0x5a57e10, unregister=0x5a4bb80, resume=RESUME)
ADDR.update({k: v[0] for k, v in SLOTS.items()})


def compare(folder, m, eh, frames):
    o = c.Objects(prior['Unit'](folder/'seed.o'))
    names = dict(construct='construct', cleanup=o.find('drop_in_place', 'slow_engine..Slow'),
                 prepare=o.find('7prepare17'), release=o.find('7release17'),
                 unregister=o.find('10unregister17'), resume='_Unwind_Resume')
    records, bodies = [], bytearray()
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
                require(kind == 9 and fragment in label, key)
                if target is not None:
                    require(m.relative[slot] == target, key)
            else:
                require(kind == 4, 'direct transfer')
            require(names.setdefault(key, label) == label, 'symbol binding ' + key)
            edges.append([pos, key, label, refs[pos]])
            relocs.append(dict(offset=pos, width=4, kind=kind, addend=add))
        unwind = c.metadata(o, e, idx, code, m, eh, frames, va)
        records.append(dict(start=va, end=va+length, role=role, symbol=names[role], edges=edges,
                            source_offset=len(bodies), source_body_sha256=digest(code),
                            target=native.hex(), target_body_sha256=digest(native),
                            relocations=relocs, raw_equal=sum(x == y for x,y in zip(native, code)),
                            unwind=unwind))
        bodies.extend(code)
    other = c.Objects(prior['Unit'](folder/'plain.o'))
    e, idx, plain = other.text('construct')
    va = ADDR['construct']
    native = m.read(va, LENGTHS['construct'])
    refs = operands(native, va)
    wrong = [i for i, (x,y) in enumerate(zip(bodies[:len(native)], plain, strict=True)) if x != y]
    require(wrong == [70,86,121] and refs.keys() == other.links(e, idx).keys(), 'plain layout')
    reject(lambda: c.place(plain, va, refs.items(), native))
    reject(lambda: c.place(bodies[:len(native)], va, {**refs, 160: refs[304], 304: refs[160]}.items(), native))
    return dict(records=records, plain=plain.hex(), changes=wrong), bytes(bodies)


def context(m, frames, elf):
    dyn = elf.get_section_by_name('.rela.dyn')
    copy, = (r for r in dyn.iter_relocations() if r['r_offset'] == ADDR['memcpy'])
    require(copy['r_info_type'] == 6 and copy['r_addend'] == 0 and
            elf.get_section(dyn['sh_link']).get_symbol(copy['r_info_sym']).name == 'memcpy', 'copy import')
    caller = 0x5a6bfb0
    require(frames[caller]['end'] == 0x5a6c8ec, 'caller extent')
    code = m.read(caller, frames[caller]['end']-caller)
    block = m.read(0x5a6c5c3, 92)
    require(block[:53].hex() == '488dbc2408550000488db42440120000ba3804000041ffd54084ed7408'
            'c684243959000001488dbc2440120000488db42408550000', 'copy, flag and arguments')
    require(block[53] == 0xe8 and 0x5a6c5fd+int.from_bytes(block[54:58],'little',signed=True)
            == ADDR['construct'], 'constructor call')
    require(block[65:].hex() == '488dbc24b0020000488db42440120000b915000000ff1579f6a700'
            and m.relative[0x64ebc98] == 0x5649680, 'consumer')
    load = m.read(0x5a6c07c,7)
    require(load[:3].hex() == '4c8b2d' and 0x5a6c083+int.from_bytes(load[3:],'little',signed=True)
            == ADDR['memcpy'], 'r13 source')
    literals = {}
    for pc, op, dst, value in [(0x5a6c5fd, '488d15', 0x93afc4, 'node_slow_abci_engine'),
                               (0x38c6616, '488d05', 0x459fd8, 'true'),
                               (0x38c661d, '488d35', 0x7a145d, 'false'),
                               (0x38c6634, '488d35', 0x7a14dc, 'abci_engine')]:
        ins = m.read(pc,7)
        require(ins[:3].hex() == op and pc+7+int.from_bytes(ins[3:],'little',signed=True) == dst
                and m.read(dst,len(value)) == value.encode(), 'literal')
        literals[pc] = dict(instruction=ins.hex(), address=dst, value=value)
    helpers = {}
    for start, end in [(0x38c6590,0x38c66ec),(0x5a07ec0,0x5a0871c),(0x5a57e10,0x5a58b98),
                       (0x5a4bb80,0x5a4bc03)]:
        require(frames[start]['end'] == end, 'helper extent')
        helpers[start] = dict(frame=frames[start], sha256=digest(m.read(start,end-start)))
    return dict(caller=frames[caller], caller_sha256=digest(code), call_block=block.hex(),
                load=load.hex(), literals=literals, helpers=helpers, consumer=m.relative[0x64ebc98],
                slots={slot:m.relative[slot] for slot,t,_ in SLOTS.values() if t is not None})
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
    for name in ('seed.o', 'plain.o'):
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
    doc.update(target_sha256=sha, context=context(m, frames, elf),
               objects={name:digest((args.first/name).read_bytes()) for name in ('seed.o','plain.o')})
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
    print('Plain u64 control rejected at offsets', doc['changes'])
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
                'constructor bounds')
        windows.append(dict(
            id=WINDOW_PREFIX + format(va, 'x'),
            label=f'Slow ABCI engine constructor ({va:#x})',
            component='node-runtime', target='node115', start=va, end=va+size,
            target_body_sha256=row['target_body_sha256'],
            source=dict(path=code, offset=row['source_offset'], length=size, encoding='binary',
                        body_sha256=row['source_body_sha256']),
            source_kind='first-party clean-room rebuild',
            boundary_basis='Full #115 FDE, matching STT_FUNC, decoded CFI and exception table',
            evidence=evidence, relocations=dict(path=evidence, pointer=['records', index, 'relocations'])))
    require([w['start'] for w in windows] == list(NEW),
            'constructor only')
    return dict(windows=windows, evidence_sha256={code: bodies_sha, evidence: census_sha})
