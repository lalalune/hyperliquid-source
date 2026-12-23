"""RE-012 #3927. Check the outer NV reader drops and their unwind paths."""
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

WINDOW_PREFIX = 'node115-gossip-reader-stack-'
NEW = {0x5a3bb70: 'reader', 0x5a49ac0: 'timed'}
SLOTS = dict(prior['SLOTS'], free=(0x64df4a0, 0x635de30, '_rjem_sdallocx'))
CHAIN = dict(prior['LINKS'],
             timed='header header timeout payload free payload free free resume resume',
             timeout='header arc1 payload free arc0 timer free sleep panic timer resume panic',
             header='arc1 arc0 timer timer panic resume', payload='arc1 arc0 timer timer panic resume')
CHAIN['reader'] = CHAIN['timed']
LENGTHS = dict(reader=388, timed=383, timer=136, handle=43, timeout=247, header=141, payload=141, sleep=96)
ADDR = dict(reader=0x5a3bb70, handle=0x5a4f0e0, deadline=0x5a49c40, timeout=0x5a45860, header=0x5a47120, payload=0x5a462f0,
            sleep=0x5a423a0, timer=0x5a52490, timed=0x5a49ac0, resume=RESUME)
ADDR.update({name: val[0] for name, val in SLOTS.items()})


def locate(o, root):
    names = {'resume': '_Unwind_Resume'}
    for key, part in [(root, 'place$LT$deadline_exchange..'+root),
                      ('timeout', 'timeout..Timeout$LT$deadline_exchange..read'),
                      ('timer', 'Option$LT$tokio..runtime..Timer'),
                      ('handle', 'place$LT$tokio..runtime..scheduler..Handle'),
                      ('header', 'transfer$LT$$LP$u32'), ('payload', 'transfer$LT$usize'),
                      ('sleep', 'place$LT$tokio..time..sleep..Sleep')]:
        names[key] = o.find('drop_in_place', part)
    return names


def compare(folder, m, eh, frames):
    records, bodies, unequal = [], bytearray(), []
    helpers = {}
    for root in NEW.values():
        o = c.Objects(prior['Unit'](folder/(root+'.o')))
        names = locate(o, root)
        for role, length in LENGTHS.items():
            if role in NEW.values() and role != root:
                continue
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
            unwind = c.metadata(o, e, idx, code, m, eh, frames, va)
            if role == root:
                h, p = [next(x[0] for x in edges if x[1] == k) for k in ('header', 'payload')]
                reject(lambda: c.place(code, va, {**refs, h: refs[p], p: refs[h]}.items(), native))
            else:
                require(helpers.setdefault(role, code) == code, 'shared helper ' + role)
            records.append(dict(start=va, end=va+length, role=role, symbol=names[role], edges=edges,
                                source_offset=len(bodies), source_body_sha256=digest(code), driver=root,
                                target=native.hex(), target_body_sha256=digest(native),
                                relocations=relocs, raw_equal=sum(x == y for x,y in zip(native, code)),
                                unwind=unwind))
            bodies.extend(code)
        require(names['arc0'] != names['arc1'], 'Arc binding')
    for profile, role, size in [('standard', 'timed', 407), ('timed', 'reader', 19)]:
        o = c.Objects(prior['Unit'](folder/(profile+'.o')))
        name = o.find('drop_in_place', 'place$LT$deadline_exchange..'+role)
        e, idx, code = o.text(name)
        va = ADDR[role]
        native = m.read(va, LENGTHS[role])
        refs = operands(native, va)
        reject(lambda: c.place(code, va, refs.items(), native))
        require(len(code) == size, 'control ' + profile)
        links = [[k, t, a, symbol(e, sym)] for k,(t,a,sym) in sorted(o.links(e,idx).items())]
        if role == 'timed':
            fields = {p+i for p in refs if p < 282 for i in range(4)}
            require(min(i for i,(x,y) in enumerate(zip(code,native))
                        if x != y and i not in fields) == 294, 'unwind mismatch')
        else:
            require(len(links) == 1 and 'deadline_exchange..timed' in links[0][3], 'outlined child')
        unequal.append(dict(profile=profile, role=role, symbol=name, source=code.hex(), links=links,
                            target=native.hex(), frame=frames[va]))
    return dict(records=records, unequal=unequal), bytes(bodies)


def call_sites(blob, base, size):
    pos = 0

    def number():
        nonlocal pos
        result = 0
        for shift in range(0, 35, 7):
            require(pos < len(blob), 'truncated ULEB')
            byte = blob[pos]
            pos += 1
            result |= (byte & 127) << shift
            if byte < 128:
                return result
        raise ValueError('oversized ULEB')

    require(blob[:2] in (b'\xff\x9b', b'\xff\xff'), 'LPStart and type format')
    pos = 2
    if blob[1] == 0x9b:
        number()
    require(blob[pos:pos+1] == b'\x01', 'call site ULEB encoding')
    pos += 1
    length = number()
    end = pos + length
    require(end <= len(blob), 'call site extent')
    sites = []
    last = 0
    while pos < end:
        offset, n, pad, action = (number() for _ in range(4))
        require(last <= offset < offset+n <= size and pad < size, 'call site bounds')
        last = offset+n
        sites.append([base+offset, base+last, base+pad if pad else 0, action])
    require(pos == end, 'call site alignment')
    return sites, pos


def unwind_edges(m, frames):
    poll = 0x5a806f0
    result = {}
    for va, length, count, required in [
            (poll, 286, 47, [
                [0x5a80825, 0x5a80844, 0x5a808a8, 0],
                [0x5a80849, 0x5a80868, 0x5a808a0, 0],
                [0x5a8086d, 0x5a8088c, 0x5a80891, 0],
                [0x5a808ab, 0x5a808c9, 0x5a814e4, 1],
                [0x5a81541, 0x5a81549, 0x5a81578, 1],
                [0x5a81551, 0x5a81559, 0x5a81566, 1]]),
            (ADDR['timed'], 33, 5, [
                [0x5a49b4d, 0x5a49b52, 0x5a49c29, 0],
                [0x5a49b6a, 0x5a49b6f, 0x5a49bf8, 0],
                [0x5a49ba7, 0x5a49bac, 0x5a49bda, 0]]),
            (ADDR['reader'], 33, 5, [
                [0x5a3bc02, 0x5a3bc07, 0x5a3bcde, 0],
                [0x5a3bc1f, 0x5a3bc24, 0x5a3bcad, 0],
                [0x5a3bc5c, 0x5a3bc61, 0x5a3bc8f, 0]])]:
        frame = frames[va]
        blob = m.read(frame['lsda'], length)
        size = frame['end']-va
        sites, used = call_sites(blob, va, size)
        require(used == length and len(sites) == count and all(x in sites for x in required),
                'landing pads')
        reject(lambda: call_sites(blob[:-1], va, size))
        reject(lambda: call_sites(blob, va, 1))
        result[va] = dict(raw=blob.hex(), sites=sites)
    jumps = m.read(0x5a80891, 31)
    require(jumps.hex() == '4989c74c8db350030000e9a10c00004989c7e9a90c00004989c7488b7c2440',
            'landing pad joins')
    panic = {}
    for pc in (0x5a814e4, 0x5a81578, 0x5a81566):
        inst = m.read(pc, 6)
        require(inst[:2] == b'\xff\x15' and pc+6+int.from_bytes(inst[2:],'little',signed=True)
                == SLOTS['panic'][0], 'panic on second unwind')
        panic[pc] = inst.hex()
    return dict(tables=result, joins=jumps.hex(), panic=panic)


def dispatch(m):
    rows = []
    for pc, base, tag, lea, table, expected in [
            (0x5a80720, 0xa0, 0x910, 0x5a8073f, 0x939a44,
             [0x5a8074f, 0x5a80837, 0x5a80825, 0x5a80762]),
            (0x5a80762, 0xb8, 0x908, 0x5a8077c, 0x939a54,
             [0x5a8078c, 0x5a8085b, 0x5a80849, 0x5a807ad]),
            (0x5a807ad, 0x350, 0x902, 0x5a807cc, 0x939a64,
             [0x5a807dc, 0x5a8087f, 0x5a8086d, 0x5a80bc5])]:
        code = m.read(pc, lea+16-pc)
        require(code[:3].hex() == '488d83' and int.from_bytes(code[3:7],'little') == tag
                and code[12:15].hex() == '0fb683' and code[15:19] == code[3:7]
                and int.from_bytes(code[22:26],'little') == base, 'state load')
        require(code[-16:-13].hex() == '488d0d'
                and lea+7+int.from_bytes(code[-13:-9], 'little', signed=True) == table
                and code[-9:].hex() == '486304814801c8ffe0', 'switch')
        data = m.read(table,16)
        dest = [table+int.from_bytes(data[i:i+4], 'little', signed=True) for i in range(0,16,4)]
        require(dest == expected, 'dispatch targets')
        rows.append(dict(pc=pc, base=base, tag=tag, code=code.hex(), table=table,
                         raw=data.hex(), targets=dest))
    cleanup = m.read(0x5a81533, 0x33)
    require(cleanup.hex() == 'c6830109000000c68302090000024c89f7e8f786fcff488b442428c60002'
            '4c89e7e86785fcff488b442420c60002e945f3ffff', 'nested cleanup')
    return dict(switches=rows, cleanup=cleanup.hex(), reader_call=m.read(0x5a808ab,10).hex())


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
    for name in ('reader.o', 'timed.o', 'standard.o'):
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
    poll = 0x5a806f0
    require(frames[poll]['end'] == 0x5a81584, 'poll extent')
    code = m.read(poll, frames[poll]['end']-poll)
    incoming = {poll+p-1: dst for p, dst in operands(code,poll).items()
                if dst in (ADDR['reader'], ADDR['timed'], ADDR['deadline'], ADDR['timeout'])}
    require(incoming == {0x5a808b0: 0x5a3bb70, 0x5a81544: 0x5a49c40, 0x5a81554: 0x5a49ac0,
                         0x5a80e31: 0x5a45860, 0x5a8147e: 0x5a45860}, 'reader edges')
    arguments = {}
    for pc, prefix, address, value in [
            (0x5a808e6, '4c8d35', 0x93b8f1, b'nv_stream_msg'),
            (0x5a808ff, '488d0d', 0x93b8e0, b'gossip stream msg'),
            (0x5a8095e, 'f20f1005', 0x459b70, bytes.fromhex('0000000000003440'))]:
        op = bytes.fromhex(prefix)
        raw = m.read(pc, len(op)+4)
        require(raw[:-4] == op and pc+len(raw)+int.from_bytes(raw[-4:],'little',signed=True) == address
                and m.read(address,len(value)) == value, 'reader argument')
        arguments[pc] = dict(instruction=raw.hex(), address=address, value=value.hex())
    require(m.read(0x5a80918,11).hex() == '48c783e800000080969800', 'read limit')
    doc.update(exception_paths=unwind_edges(m, frames), dispatch=dispatch(m),
               arguments=arguments, limit=m.read(0x5a80918,11).hex())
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
        print(row['driver'], hex(row['start']), row['role'], 'raw equal', row['raw_equal'],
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
            label=f'NV stream {role} future drop ({va:#x})',
            component='node-runtime', target='node115', start=va, end=va+size,
            target_body_sha256=row['target_body_sha256'],
            source=dict(path=code, offset=row['source_offset'], length=size, encoding='binary',
                        body_sha256=row['source_body_sha256']),
            source_kind='first-party clean-room rebuild',
            boundary_basis='Full #115 FDE, matching STT_FUNC, decoded CFI and exception table',
            evidence=evidence, relocations=dict(path=evidence, pointer=['records', index, 'relocations'])))
    require([w['start'] for w in windows] == list(NEW),
            'reader and timed only')
    return dict(windows=windows, evidence_sha256={code: bodies_sha, evidence: census_sha})
