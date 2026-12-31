"""RE-012 #3927. Compare the outer receive wrapper, including inlined Tokio cancellation."""
import argparse
import json
import sys
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT/'research/work-items/RE-012-node115-node-time-lock-directory/listing'))
from listing import RESUME, c, controls, digest, operands, reject, require, symbol

START, SIZE = 0x5a5b020, 276
NEW = (START,)
WINDOW_PREFIX = 'node115-gossip-waiter-drop-'
SITES = {
    222: (9, 'RawMutex9lock_slow', 0x64e01f8, 0x5bb59d0),
    238: (9, 'RawMutex11unlock_slow', 0x64e0f38, 0x5bb5650),
    266: (4, '_Unwind_Resume', RESUME, None),
    272: (9, 'panic_in_cleanup', 0x64df4c0, 0x1680cab),
}


def caller(m, frames):
    va = 0x5a82670
    require(frames[va]['end'] == 0x5a89535, 'poll extent')
    raw = m.read(va, frames[va]['end']-va)
    ins = list(Cs(CS_ARCH_X86, CS_MODE_64).disasm(raw, va))
    require(sum(i.size for i in ins) == len(raw), 'poll decode')
    site, = [i.address for i in ins if i.bytes[0] == 0xe8 and int(i.op_str, 16) == START]
    require(site == 0x5a892d3 and m.read(site-8, 8).hex() == 'c60002488b7c2428', 'cleanup edge')
    # This block builds the wrapper at frame+0x1b0. The two four-byte
    # context stores explain the space after the inner receive future.
    start = 0x5a86db9
    block = m.read(start, 0x5a86e20-start)
    expected = [
        'lea rax, [rbx + 0x178]', 'mov ecx, dword ptr [rbx + 0x1a0]',
        'lea rdx, [rbx + 0x1b0]', 'mov qword ptr [rsp + 0x28], rdx',
        'mov qword ptr [rbx + 0x1b0], rax', 'mov dword ptr [rbx + 0x200], ecx',
        'lea rdx, [rbx + 0x208]', 'mov qword ptr [rsp + 0x20], rdx',
        'mov byte ptr [rbx + 0x208], 0', 'mov qword ptr [rbx + 0x1b8], rax',
        'mov dword ptr [rbx + 0x204], ecx', 'lea r12, [rbx + 0x1c0]',
        'mov qword ptr [rbx + 0x1c0], rax', 'lea rcx, [rbx + 0x1f8]',
        'mov qword ptr [rsp + 0x18], rcx', 'mov byte ptr [rbx + 0x1f8], 0']
    require([i.mnemonic+' '+i.op_str for i in ins if start <= i.address < 0x5a86e20] == expected,
            'receiver and context initialization')
    # Selected reconnect log arguments. Pin both LEAs in the formatter chain.
    def lea(site, prefix, addr):
        code = m.read(site, 7)
        require(code[:3] == bytes.fromhex(prefix) and
                site+7+int.from_bytes(code[3:], 'little', signed=True) == addr, 'formatter edge')
        return code.hex()

    require(m.read(0x5a860ec, 6).hex() == '89aba0010000' and
            m.read(0x5a873ba, 15).hex() == '488d83a00100004889842460020000' and
            m.read(0x5a8741e, 16).hex() == '488d84246002000048898424f0050000' and
            m.read(0x5a87435, 8).hex() == '48898424f8050000', 'context argument')
    edges = {0x5a8739f: lea(0x5a8739f,'488d05',0x93b9d4),
             0x5a8742e: lea(0x5a8742e,'488d05',0x5829c20),
             0x5829c37: lea(0x5829c37,'488d05',0x5a2d200),
             0x5a2d223: lea(0x5a2d223,'488d35',0x93a200)}
    require(m.read(0x93a200, 2) == b'Ip' and m.read(0x93b9d4, 21) == b'forward_client_blocks',
            'reconnect and IP literals')
    return dict(format_edges=edges, producer=m.read(0x5a860ec,6).hex(),
                reconnect=m.read(0x5a8739f,0x5a8743d-0x5a8739f).hex(), init=start, init_hex=block.hex(), frame=frames[va], sha256=digest(raw), site=site, context=m.read(site-8, 13).hex())


class Unit:
    def __init__(self, path):
        self.path = path

    def glob(self, _):
        return [self.path]


def compare(folder, m, eh, frames):
    native = m.read(START, SIZE)
    refs = operands(native, START)
    require(refs == {p: spec[2] for p, spec in SITES.items()}, 'all external fields')
    data = {}
    for mode in ('direct', 'wider'):
        path = folder/(mode+'.o')
        obj = c.Objects(Unit(path))
        name = obj.find('drop_in_place', 'waiter..wait..')
        e, idx, body = obj.text(name)
        links = obj.links(e, idx)
        require(len(body) == SIZE and links.keys() == refs.keys(), 'extent and fields')
        relocs = []
        for off, (kind, fragment, dst, target) in SITES.items():
            ty, add, sym = links[off]
            label = symbol(e, sym)
            require((ty, add) == (kind, -4) and fragment in label, 'relocation')
            if target is not None:
                require(m.relative[dst] == target, 'slot destination')
            relocs.append(dict(offset=off, width=4, kind=ty, addend=add, symbol=label,
                               destination=dst, relative_target=target))
        if mode == 'direct':
            code = body
            controls(code, START, refs, native)
            data['records'] = [dict(start=START, end=START+SIZE, symbol=name, source_offset=0,
                                    source_body_sha256=digest(code), target_body_sha256=digest(native),
                                    target=native.hex(), relocations=relocs,
                                    raw_equal=sum(x == y for x,y in zip(code, native, strict=True)),
                                    unwind=c.metadata(obj, e, idx, code, m, eh, frames, START))]
        else:
            reject(lambda: c.place(body, START, refs.items(), native))
            diff = [i for i, (x, y) in enumerate(zip(code, body, strict=True)) if x != y]
            require(diff == [23,34,38,46,75,83,92,100,131,140,175,258]
                    and all(body[p] == code[p]+8 for p in diff), 'inner offsets')
            data['negative'] = dict(symbol=name, body=body.hex(), changed=diff, relocations=relocs)
    poll = c.Objects(Unit(folder/'poll.o'))
    _, _, short = poll.text(poll.find('drop_in_place','waiter..wait..'))
    name = poll.find('6waiter4wait28')
    _, _, body = poll.text(name)
    ins = list(Cs(CS_ARCH_X86, CS_MODE_64).disasm(body, 0))
    ops = [i.mnemonic+' '+i.op_str for i in ins if 0x2b <= i.address < 0x49]
    require(len(short) == 22 and ops == [
        'mov rax, qword ptr [rbx]', 'mov qword ptr [rbx + 8], rax',
        'mov ecx, dword ptr [rbx + 0x50]', 'mov dword ptr [rbx + 0x54], ecx',
        'mov qword ptr [rbx + 0x10], rax', 'lea rax, [rbx + 0x48]',
        'mov qword ptr [rsp + 0x28], rax', 'mov byte ptr [rbx + 0x48], 0'],
        'retained poll control')
    data['poll_control'] = dict(symbol=name, sha256=digest(body), length=len(body),
                                init_offset=43, init_hex=body[43:73].hex(), drop_hex=short.hex())
    return data, code


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('builds', nargs=2, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    m = c.exits.arg.count.rep.readers.Image()
    sha = digest(m.data)
    require(sha == c.exits.v.LINK.BASE.TARGET_SHA, 'node #115')
    elf = c.ELFFile(c.BytesIO(m.data))
    eh = elf.get_section_by_name('.eh_frame')
    stub = m.read(RESUME, 6)
    slot = RESUME + 6 + int.from_bytes(stub[2:], 'little', signed=True)
    require(stub[:2] == b'\xff\x25' and slot == 0x64ee178, 'resume stub')
    plt = elf.get_section_by_name('.rela.plt')
    jump, = (r for r in plt.iter_relocations() if r['r_offset'] == slot)
    imp = elf.get_section(plt['sh_link']).get_symbol(jump['r_info_sym'])
    require(jump['r_info_type'] == 7 and imp.name == '_Unwind_Resume', 'resume import')
    _, entries = c.exits.arg.count.output.pool.counter.eh_frame_records(m.data)
    frames = {r['start']: r for r in entries}
    rows = [r for r in entries if r['start'] < START+SIZE and r['end'] > START]
    require(rows == [frames[START]] and frames[START]['end'] == START+SIZE, 'unique complete FDE')
    for variant in ('direct.o', 'wider.o', 'poll.o'):
        a, b = (d/variant for d in args.builds)
        require(not a.samefile(b) and a.read_bytes() == b.read_bytes(), 'two independent objects')
    doc, code = compare(args.builds[0], m, eh, frames)
    require((doc, code) == compare(args.builds[1], m, eh, frames), 'comparison drift')
    doc.update(target_sha256=sha, caller=caller(m, frames),
               resume=dict(stub=stub.hex(), slot=slot, symbol=imp.name))
    print('RE-012 #3927 Linux x86-64 node #115', sha)
    for name, data in [('census.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode()), ('bodies.bin', code)]:
        if args.write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, 'replay '+name)
        print(name, digest(data))
    print(hex(START), 'raw equal', doc['records'][0]['raw_equal'], 'fixed', SIZE-4*len(SITES),
          'placed', SIZE)
    print('Retained poll reproduces +0x50 to +0x54 context copy but shortens drop to 22')
    print('Rejected 276 mutations, 4 shifted destinations, 2 extent changes and 12-offset negative')


def build_delta(records, bodies_sha, census_sha):
    row, = records
    require((row['start'], row['end']) == (START, START + SIZE) and
            [r['offset'] for r in row['relocations']] == list(SITES), 'waiter bounds')
    code, data = (str((HERE / name).relative_to(ROOT)) for name in ('bodies.bin', 'census.json'))
    win = dict(id=WINDOW_PREFIX + '5a5b020', label='Gossip waiter future drop (0x5a5b020)',
               component='node-runtime', target='node115', start=START, end=START + SIZE,
               target_body_sha256=row['target_body_sha256'],
               source=dict(path=code, offset=0, length=SIZE, encoding='binary',
                           body_sha256=row['source_body_sha256']),
               source_kind='first-party clean-room rebuild',
               boundary_basis='Full #115 FDE, ET_REL STT_FUNC, CFI and exception table',
               evidence=data, relocations=dict(path=data, pointer=['records', 0, 'relocations']))
    return dict(windows=[win], evidence_sha256={code: bodies_sha, data: census_sha})


if __name__ == '__main__':
    main()
