"""Compare next-call reachability at #115 VA 0x1568de0, including landing pads."""
import argparse
from hashlib import sha256
import json
from pathlib import Path

import capstone as cs
import unwind

require = unwind.require
HERE = Path(__file__).resolve().parent
SEARCH = 0x156b230
# Allocation error, the three panic helpers, panic_in_cleanup and _Unwind_Resume.
NORETURN = {0x64df498, 0x64df570, 0x64df730, 0x64df670, 0x64df4c0, 0x63f0a50}
# The four unrolled lanes, single-window loop and final overlapping window.
LANES = [('mov', 'rbx'), ('lea', '[rbx + 0x10]'), ('lea', '[rbx + 0x20]'),
         ('lea', '[rbx + 0x30]')]


def identify(insns, sites, native):
    """Identify the six search calls by their local RSI and ECX setup."""
    single, length, flag = ('r15', 'r13', 'r14d') if native else ('r13', 'r14', 'r12d')
    forms = LANES + [('mov', single), ('lea', f'[{length} - 0x15]')]
    jumps = {i.operands[0].imm for i in insns.values() if i.group(cs.CS_GRP_JUMP)}
    jumps.update(s['landing'] for s in sites if s['landing'])
    setup = {}
    ids = {}
    for index, site in enumerate(sites):
        pc = site['pc']
        require(insns[pc].mnemonic == 'call', 'call PC')
        if site['dest'] != SEARCH:
            ids[pc] = index
            continue
        writes = {}
        for p in reversed([a for a in insns if a < pc]):
            i = insns[p]
            require(not i.group(cs.CS_GRP_JUMP) and i.mnemonic != 'call'
                    and p+i.size not in jumps, 'split setup')
            for reg in i.regs_access()[1]:
                name = i.reg_name(reg)
                if name in ('rsi', 'ecx'):
                    writes.setdefault(name, i)
                require(name not in ('esi', 'si', 'sil', 'rcx', 'cx', 'cl', 'ch'), 'partial setup')
            if len(writes) == 2:
                break
        rsi, ecx = writes['rsi'], writes['ecx']
        require(rsi.op_str.startswith('rsi, '), 'offset destination')
        lane = forms.index((rsi.mnemonic, rsi.op_str[5:]))
        expected = ('xor', 'ecx, ecx') if lane in (0, 4) else ('mov', 'ecx, '+flag)
        require((ecx.mnemonic, ecx.op_str) == expected, 'flag source')
        ident = [6, 7, 8, 9, 10, 13][lane]
        ids[pc] = ident
        setup[ident] = dict(pc=pc, index=index, offset=rsi.op_str, flag=ecx.op_str)
    require(sorted(ids.values()) == list(range(35)) and len(setup) == 6, 'call bijection')
    return ids, setup


def graph(data, sites, native, omit_sign=False):
    insns = unwind.v.count.decode(data)
    ids, setup = identify(insns, sites, native)
    require(set(ids) == {p for p, i in insns.items() if i.mnemonic == 'call'}, 'call coverage')

    def next_calls(start):
        todo, seen, found = [start], set(), set()
        while todo:
            pc = todo.pop()
            if pc in seen:
                continue
            seen.add(pc)
            i = insns[pc]
            if pc in ids:
                found.add(ids[pc])
                continue
            if i.mnemonic == 'ret':
                found.add(35)  # Normal return sink.
                continue
            require(i.mnemonic != 'ud2', 'unexplained trap')
            if i.group(cs.CS_GRP_JUMP):
                require(i.operands[0].type == cs.x86.X86_OP_IMM, 'branch target')
                if not (omit_sign and pc == 0x65d):
                    todo.append(i.operands[0].imm)
            if i.mnemonic != 'jmp':
                todo.append(pc+i.size)
        return sorted(found)

    if native:
        require(data[0x61b:0x623].hex() == '4929dd747a4c89ef', 'native suffix')
    else:
        require(data[0x65a:0x668].hex() == '4929de0f88d6020000747c4c89f7'
                and next_calls(insns[0x65d].operands[0].imm) == [29], 'suffix sign edge')
    edges = {}
    for site in sites:
        pc = site['pc']
        normal = [] if site['dest'] in NORETURN else next_calls(pc+insns[pc].size)
        cleanup = next_calls(site['landing']) if site['landing'] else []
        edges[ids[pc]] = dict(normal=normal, cleanup=cleanup, dest=site['dest'], action=site['action'])
    require(next_calls(0) == [0], 'entry call')
    return dict(setup=setup, edges=edges)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    packet = json.loads((HERE/'unwind.json').read_bytes())
    row = packet['initializer']
    image = unwind.v.count.rep.readers.Image()
    native, source = [bytes.fromhex(row[k]) for k in ('native', 'body')]
    require(image.read(unwind.v.INIT, 2364, '.text') == native and
            packet['target_sha256'] == unwind.v.count.rep.readers.SHA, 'target')
    calls = unwind.inspect(row)
    require(calls == packet['comparison'], 'table drift')
    a = graph(native, calls['native'], True)
    b = graph(source, calls['source'], False)
    require([b['setup'][j]['index'] for j in (6, 7, 8, 9, 10, 13)] == [7, 8, 9, 10, 6, 13],
            'search order')
    require(all(j == s['index'] for j, s in a['setup'].items()), 'native order')
    delta = {}
    for i, expected in a['edges'].items():
        actual = b['edges'][i]
        if actual != expected:
            require(actual == dict(expected, normal=expected['normal']+[29]), 'unexpected path')
            delta[i] = [29]
    require(sorted(delta) == [1, 6, 7, 8, 9, 10, 13], 'sign predecessors')
    require(graph(source, calls['source'], False, True)['edges'] == a['edges'], 'residual path')
    require([p for p in a['edges'] if 29 in a['edges'][p]['normal']] == [11, 16],
            'allocator paths')
    for data, sites, offset, is_native in [(native, calls['native'], 0x36c, True),
                                           (source, calls['source'], 0x65e, False)]:
        bad = bytearray(data)
        bad[offset] ^= 1
        try:
            graph(bad, sites, is_native)
        except ValueError:
            continue
        raise ValueError('accepted changed lane or sign branch')
    payload = dict(target_sha256=packet['target_sha256'], native=a, source=b, extra=delta)
    encoded = (json.dumps(payload, indent=2)+'\n').encode()
    report = HERE/'flow.json'
    if args.write:
        report.write_bytes(encoded)
    require(report.read_bytes() == encoded, 'graph export')
    print(packet['target_sha256'])
    print('35 call sites, search IDs 6/7/8/9/10/13 at object indices 7/8/9/10/6/13')
    print('Native normal and cleanup edges', *(sum(len(r[k]) for r in a['edges'].values())
                                               for k in ('normal', 'cleanup')))
    print('Additional object edges to 29 from', sorted(delta))
    print('Ignoring only the taken edge at +0x65d restores the next-call graph')
    print('Changed search offset and sign condition rejected')
    print('flow.json', sha256(encoded).hexdigest())


if __name__ == '__main__':
    main()
