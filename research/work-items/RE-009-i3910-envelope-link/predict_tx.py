"""Resolve the native envelope and four variant drops from outside their nine live subjects."""
from bisect import bisect_right
from collections import Counter, defaultdict
from pathlib import Path
import json
import re
import struct
import sys

import capstone

from capture_tx import ALL, ARMS, LABELS, NODE, TX, c, require, sha, write


def model(links):
    """Strip everything except the actual LTO object symbols, RELAs and constants."""
    tx = links[4]['et_rel']
    require(len({link['et_rel']['sha256'] for link in links[4:]}) == 1, 'different compiler members')
    require(len(links) == 9, 'unexpected scope')
    result = {}
    for label, link in zip(LABELS, links[4:], strict=True):
        obj = link['et_rel']
        name, = obj['names']
        if label != 'tx':
            require('TxEip'+label+'$GT$' in name, 'wrong variant')
        result[label] = dict(symbol=name, body=obj['bytes'], fields=obj['relas'])
    result['tx']['table'] = tx['table']
    return result


def one(values):
    item, = set(values)
    return item


def value(data, offset, start):
    return start+offset+4+struct.unpack_from('<i', data, offset)[0]


def cases(model):
    expected = {}
    for key in LABELS[1:]:
        row = model[key]
        expected[key] = len(bytes.fromhex(row['body']))
    return expected


class Outside:
    """Expose outside text, FDE extents, data constants and data pointers only."""

    def __init__(self, t, fill):
        sec = t.elf.secs['.text']
        self.base = sec['address']
        self.lengths = {a: f['end']-a for a, f in t.elf.fdes.items()}
        text = bytearray(t.read(self.base, sec['size']))
        for a in ALL:
            n = self.lengths[a]
            start = a-self.base
            require(0 <= start < start+n <= len(text), 'text range')
            text[start:start+n] = bytes([fill])*n
        self.text = bytes(text)
        self.decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.ptr = t.node.pointer
        self.data = {}
        for name in ('.rodata', '.data.rel.ro'):
            sec = t.elf.secs[name]
            self.data[name] = sec['address'], t.read(sec['address'], sec['size'])

    def read(self, addr, n, name='.rodata'):
        base, data = self.data[name]
        start = addr-base
        require(0 <= start < start+n <= len(data), 'constant bounds')
        return data[start:start+n]

    def outside(self, addr):
        offset = addr-self.base
        n = self.lengths[addr]
        require(not any(addr < a+self.lengths[a] and a < addr+n for a in ALL), 'hidden body')
        return self.text[offset:offset+n]

    def calls(self, va):
        raw = self.outside(va)
        lines = list(self.decoder.disasm_lite(raw, va))
        require(sum(n for _, n, _, _ in lines) == len(raw), 'incomplete owner decode')
        return lines


def owner(view, sizes):
    """A unique outside direct caller of TX directly calls the four required extents."""
    starts = sorted(view.lengths)
    calls = defaultdict(list)
    for m in re.finditer(rb'[\xe8\xe9]', view.text):
        if m.end()+4 > len(view.text) or value(view.text, m.end(), view.base) != TX:
            continue
        pc = view.base+m.start()
        a = starts[bisect_right(starts, pc)-1]
        require(pc+5 <= a+view.lengths[a] and a not in ALL, 'candidate outside FDE')
        calls[a].append(pc)
    eligible = {}
    for a, pcs in calls.items():
        lines = view.calls(a)
        direct = {pc: int(arg,16) for pc,n,op,arg in lines if n == 5 and op in ('call','jmp')}
        require(sorted(pc for pc,d in direct.items() if d == TX) == pcs, 'not a direct transfer')
        census = Counter(view.lengths.get(dst) for dst in set(direct.values()))
        if all(census[n] == count for n,count in Counter(sizes.values()).items()):
            eligible[a] = lines
    a = one(eligible)
    return a, eligible[a], {hex(k): [hex(pc) for pc in v] for k,v in sorted(calls.items())}


def tag_edges(view, base, lines, sizes):
    """One transaction-type dispatch and the other uses of the same four decoders."""
    records = {pc: (n,m,arg) for pc,n,m,arg in lines}
    require(records[base+0x2c][1:] == ('movzx', 'eax, byte ptr [rsi]') and
            records[base+0x46][1:] == ('cmp', 'eax, 4'), 'tag and upper bound')
    form = [('lea','rcx, [rip '), ('movsxd', 'rax, dword ptr [rcx + rax*4]'),
            ('add', 'rax, rcx'), ('jmp', 'rax')]
    idx = one(j for j,(pc,_,op,arg) in enumerate(lines) if op == 'jmp' and arg == 'rax')
    require(lines[idx-5][2] == 'ja' and lines[idx-6][0] == base+0x46, 'bounded index')
    for (_,_,op,arg), (want, prefix) in zip(lines[idx-3:idx+1], form, strict=True):
        require(op == want and arg.startswith(prefix), 'tag dispatch')
    loc = lines[idx-3][0]-base
    table = value(view.outside(base), loc+3, base)
    labels = [table+d for d in struct.unpack('<5i', view.read(table,20))]
    require(len(set(labels)) == 5 and all(x in records for x in labels), 'dispatch destinations')
    direct = [(pc, int(arg,16)) for pc,n,op,arg in lines if n==5 and op=='call']
    uses = []
    # EIP-2718 types 1 through 4. Distinguish the two 241-byte arms via the decoder.
    for label, start in zip(('2930','1559','4844','7702'), labels[1:], strict=True):
        n, op, arg = records[start]
        require((op,arg) == ('lea','rdi, [rsp + 0x10]'), 'typed buffer')
        k,op,arg = records[start+n]
        require((op,arg) == ('mov','rsi, rsp'), 'input slice')
        pc = start+n+k
        decoder = dict(direct)[pc]
        pos = one(i for i,(p,d) in enumerate(direct) if d == decoder and p != pc)
        alt = direct[pos][0]
        at,dest = direct[pos+1]
        require(alt < at < pc and records[at-8] == (8,'lea','rdi, [rsp + 0x2e0]'), 'paired drop')
        require(view.lengths[dest] == sizes[label], 'variant extent')
        uses.append(dict(label=label, tag=len(uses)+1, decoder=hex(decoder), primary=hex(pc),
                         counterpart=hex(alt), call=hex(at), destination=hex(dest)))
    require(len({v['decoder'] for v in uses}) == len({v['destination'] for v in uses}) == 4,
            'incomplete tag assignment')
    return dict(table=hex(table), labels=list(map(hex,labels)), arms=uses)


def runtime(view, model, sizes):
    """Pools use every external same-sized FDE and no outside body selected by its address."""
    references, cohorts = defaultdict(set), {}
    for label, n in sizes.items():
        offsets = [f[0] for f in model[label]['fields']]
        candidates = []
        for a,size in view.lengths.items():
            if n != size or a in ALL:
                continue
            raw = view.outside(a)
            if c.scan.mask(raw, offsets).hex() != model[label]['body']:
                continue
            constants = set()
            for off, kind, add, name in model[label]['fields']:
                dest = value(raw,off,a)
                if kind in (4,9):
                    references[name].add(dest)
                else:
                    constants.add(hex(dest))
            candidates.append([hex(a), sorted(constants)])
        require(len(candidates) >= 2, 'insufficient role peers')
        cohorts[label] = candidates
    resolved = {key:one(values) for key,values in references.items()}
    require(len(resolved)==4 and len(set(resolved.values()))==4, 'runtime symbol set')
    require(len({tuple(peers[1]) for role in ('1559','2930') for peers in cohorts[role]})>1,
            'preserve competing constant destinations')
    return resolved, cohorts


def diagnostic(view, base, lines, source, fmt):
    """Require three diagnostic pairs within the tag witness, with location and panic target."""
    raw = view.outside(base)
    literal = bytes.fromhex(source['message'])
    sites = []
    for i,(pc, n, op, arg) in enumerate(lines):
        if (op,n) != ('lea',7) or not arg.startswith('rdi, [rip '):
            continue
        msg = value(raw,pc-base+3,base)
        lo, data = view.data['.rodata']
        if not (lo <= msg <= lo+len(data)-len(literal)) or view.read(msg,len(literal)) != literal:
            continue
        require(lines[i+1][2]=='lea' and lines[i+1][3].startswith('rdx, [rip ') and
                lines[i+2][2:] == ('mov','esi, 0x79') and lines[i+3][2]=='call' and
                lines[i+3][3].startswith('qword ptr [rip '), 'diagnostic path')
        location = value(raw,pc-base+10,base)
        n,line,col = struct.unpack('<QII',view.read(location+8,16,'.data.rel.ro'))
        path = view.ptr[location]
        require(view.read(path,n).decode() == source['filename'] and
                (line,col) == (source['line'],source['column']), 'futex location')
        require(value(raw,pc-base+21,base) == fmt, 'panic GOT destination')
        sites.append([hex(pc),hex(msg),hex(location),hex(path)])
    require(len(sites)==3, 'diagnostic count')
    return sites, one(int(s[1],16) for s in sites), one(int(s[2],16) for s in sites)


def jump(view, row):
    table = row['table']
    section = '.text.'+row['symbol']
    require(table['data'] == bytes(16).hex() and
            [r[0] for r in table['relas']] == [0,4,8,12], 'table object')
    require(all(name==section and kind==2 for _,kind,_,name in table['relas']), 'table arm symbol')
    labels = [add-place for place,_,add,_ in table['relas']]
    body = bytes.fromhex(row['body'])
    starts = {pc for pc,*_ in view.decoder.disasm_lite(body,0)}
    require(len(set(labels))==4 and set(labels) <= starts, 'table instruction boundaries')
    base, data = view.data['.rodata']
    require(base % 4 == 0, 'unaligned constant section')
    def expected(at):
        return struct.pack('<4i', *(TX+off-at for off in labels))
    address = one(base+4*j for j,(v,) in enumerate(struct.iter_unpack('<i', data))
                  if v+base+4*j == TX+labels[0] and data[j*4:j*4+16] == expected(base+4*j))
    return dict(labels=labels, va=hex(address), data=expected(address).hex(), searched=len(data)//4-3)


def solve(view, models, diagnostic_source):
    sizes = cases(models)
    a, lines, callers = owner(view,sizes)
    tags = tag_edges(view,a,lines,sizes)
    locations = {'tx':TX, **{v['label']:int(v['destination'],16) for v in tags['arms']}}
    table = jump(view,models['tx'])
    targets, peers = runtime(view,models,sizes)
    fmt = one(v for k,v in targets.items() if k.endswith('9panic_fmt'))
    evidence, msg, loc = diagnostic(view,a,lines,diagnostic_source,fmt)
    for key in sizes:
        targets[models[key]['symbol']] = locations[key]
    targets[models['tx']['table']['section']] = int(table['va'],16)
    text = one(sym for row in models.values() for _,_,_,sym in row['fields'] if sym.startswith('.rodata..Lanon.'))
    coord = one(sym for row in models.values() for _,_,_,sym in row['fields'] if sym.startswith('.data.rel.ro..Lanon.'))
    targets[text], targets[coord] = msg,loc
    require(set(targets) == {f[3] for row in models.values() for f in row['fields']}, 'symbol coverage')
    result = bytearray()
    records = []
    for label in LABELS:
        row = models[label]
        start = locations[label]
        code = bytearray.fromhex(row['body'])
        binds = []
        for off,kind,add,name in row['fields']:
            require(kind in {2,4,9} and add == -4 and code[off:off+4] == bytes(4), 'unplaced field')
            displacement = targets[name]+add-start-off
            struct.pack_into('<i',code,off,displacement)
            binds.append([off,kind,add,name,hex(targets[name])])
        records.append(dict(label=label, start=hex(start), source_offset=len(result), size=len(code),
                            object_sha256=sha(bytes.fromhex(row['body'])), placed_sha256=sha(code), fields=binds))
        result.extend(code)
    return dict(owner=hex(a), callers=callers, tags=tags, table=table, peers=peers, diagnostic=evidence,
                records=records), bytes(result)


def predict(target, models, source):
    first = solve(Outside(target,0xcc),models,source)
    repeat = solve(Outside(target,0x90),models,source)
    require(first==repeat,'hidden data dependence')
    return first


def main():
    from capture_tx import D
    target = c.refs.Target()
    require(sha(target.elf.data) == NODE,'#115 digest')
    folder = Path(sys.argv[1])
    # The solver opens neither the classifier export nor the historical registry.
    models = c.read(folder,'compiler')
    source = c.read(D,'compiler')['diagnostic']
    proof, placed = predict(target,models,source)
    write(folder,'prediction.json',proof)
    (folder/'placed.bin').write_bytes(placed)
    print('Linux #115',NODE,'hidden',','.join(map(hex,ALL)),'0xcc == 0x90')
    print('outside direct callers',len(proof['callers']),'unique owner',proof['owner'])
    print('outside peers',{k:len(v) for k,v in proof['peers'].items()})
    for edge in proof['tags']['arms']:
        print('tag',edge['tag'],edge['label'],'decoder',edge['decoder'],'drop',edge['call'],edge['destination'])
    print('dispatch',proof['table'],'futex',proof['diagnostic'])
    print('unmasked output',len(placed),sha(placed))


if __name__ == '__main__':
    main()
