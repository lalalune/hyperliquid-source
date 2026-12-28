"""#3912. Check vote and HIP3 key readers with #115 fixed code and static instruction replay."""
import csv
from hashlib import sha256
from pathlib import Path
import runpy
import struct


MANIFEST_EXTERNAL = frozenset(set())


def manifest_entries(text, external=frozenset()):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet
    other than an explicitly pinned external entry."""
    entries = {}
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith('#'):
            continue
        digest, sep, name = line.partition('  ')
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f'malformed MANIFEST line: {line!r}')
        if (name.startswith('/') or '..' in name.split('/')) and name not in external:
            raise ValueError(f'MANIFEST name escapes the packet: {name!r}')
        if name in entries:
            raise ValueError(f'duplicate MANIFEST entry: {name!r}')
        entries[name] = digest
    return entries


def check_manifest():
    from hashlib import sha256
    here = Path(__file__).resolve().parent
    entries = manifest_entries((here / 'MANIFEST.sha256').read_text(),
                               MANIFEST_EXTERNAL)
    files = {p.relative_to(here).as_posix() for p in here.rglob('*')
             if p.is_file() and p.name != 'MANIFEST.sha256'
             and '__pycache__' not in p.parts}
    if set(entries) - MANIFEST_EXTERNAL != files:
        raise ValueError('manifest packet files')
    if set(entries) & MANIFEST_EXTERNAL != MANIFEST_EXTERNAL:
        raise ValueError('manifest external files')
    for name, digest in entries.items():
        if sha256((here / name).resolve().read_bytes()).hexdigest() != digest:
            raise ValueError(f'manifest hash {name}')

BASE = Path(__file__).resolve().parents[1]
S = runpy.run_path(str(BASE/'RE-010-i3912-spot-profile-keys-115/verify.py'))
x, close, SRC, OUT, SHA, require = (S[k] for k in ('x', 'close', 'SRC', 'OUT', 'SHA', 'require'))
RMP = (0x17fbba0, 0x2f7fef0, 0x47d2d80, 0x17fbab0, 0x2f7fe00, 0x47d2c90)
JSON = (0x2cf1360, 0x45a8fe0, 0x2cf1270, 0x45a8ef0)

KEYS = {
    'SetBole': 'e,r,b,btp,P,Ps,mu,f,t,dp,du,pmv,pma,pmu,rl,mbs,adl,ri',
    'SetBole::Reserve': 't,l,y,b,s,ub,us,Mp,mp',
    'SetBole::RateLimit': 'pmdl,pmln,pmbm,ubgln,ubglm,ubuln,ubulm',
    'GasAuctionChange and GossipPriorityGasAuctionChange': 'D,E',
    'Hip3StarOperation': 'proxy,setOracle',
    'SetGossipPriority': 'G,P',
    'SetGossipPriority::Params': 'g',
    'SetUsdcEvmContract': 'l,L,i,d,b,o',
    'SetUsdcEvmContract::Link': 'a',
    'SignatureTrackerName': 'd,v,l,a',
    'ValidatorL1VoteAction': 'D,Q,C,P,G,O,E',
}


def scope():
    with (BASE/'RE-001-node115-ownership-rules/answers-round-3.tsv').open() as f:
        rows = {}
        for r in csv.DictReader(f, delimiter='\t'):
            if r['owner_on_main'] not in ('risk', 'exchange', 'orderbook') or r['answer'] != 'yes':
                continue
            if r['type'] == 'SetBole (fields of one variant)':
                r['type'], = [k for k in KEYS if k.startswith('SetBole::') and r['shows'].endswith('='+KEYS[k])]
            if r['type'] in KEYS and r['shows'].startswith('array:'):
                require((r['owner_under_rules'], r['rule']) == ('action-wire', 'R1')
                        and r['strength'] in ('strong', 'probable'), 'review')
                rows[int(r['address'], 16)] = r
    require(len(rows) == 63, 'scope')
    return rows


def replay(image, a, names, table, error, raw):
    machine = x.Machine(image)
    mem, events = machine.memory, []
    rmp = error in RMP
    require(rmp or error in JSON, 'error helper')
    scalar = not rmp and len(names) == 1

    def borrow(m):
        p, n = m.regs[x.RSI], m.regs[x.RDX]
        mem.bytes_at(p, n).decode('ascii')
        for i, word in enumerate((1 << 63, p, n)):
            mem.write(m.regs[x.RDI]+8*i, 8, word)
        events.append('borrow')

    def unknown(m):
        args = (x.RSI, x.RDX, x.RCX, x.R8) if rmp else (x.RDI, x.RSI, x.RDX, x.RCX)
        p, n, t, count = (m.regs[i] for i in args)
        require((t, count) == (table, len(names)), 'diagnostic table')
        events.append(mem.bytes_at(p, n))
        if rmp:
            mem.put_bytes(m.regs[x.RDI], bytes(32))
        else:
            m.regs[x.RAX] = 0x100

    mem.statics[0x64df640] = 0x141ca00
    machine.slots[0x141ca00] = borrow
    machine.calls[error] = unknown
    cases = {bytes([i]) for i in range(128)}
    cases.update(name for keys in KEYS.values() for name in keys.encode().split(b','))
    for name in names:
        cases.add(name+b'\0')
        for i in range(len(name)):
            cases.add(name[:i])
            cases.add(name[:i]+bytes([name[i]^1])+name[i+1:])
    for data in sorted(cases):
        events.clear()
        mem.reset(512)
        mem.put_bytes(SRC, data)
        args = {x.RDI: SRC, x.RSI: len(data)} if scalar else {x.RDI: OUT, x.RSI: SRC, x.RDX: len(data)}
        result = machine.run(a, args)
        if data in names:
            require(not events, 'unexpected diagnostic')
            if scalar:
                require(result == 0, 'unit')
            else:
                width = 1 if len(names) == 1 else 2
                require(result == OUT and mem.read(OUT, width) == names.index(data)*256 + (9 if rmp else 0),
                        f'{a:#x} index {data!r}')
        else:
            require(events == (['borrow', data] if raw else [data]), f'{a:#x} diagnostic {data!r}')
            if scalar:
                require(result == 0x100, 'error pointer')
            else:
                require(result == OUT and mem.read(OUT, 1) == (0 if rmp else 1), 'error tag')
    return len(cases)


def compare(node, w, r):
    if int(r['bytes']) not in (642, 656):
        return S['compare'](node, w, r)
    # SetBole visit_bytes uses a single compiler table section in the
    # order 2, 3, 1, indexed by the first character within each length.
    a, end = w['start'], w['end']
    body = node.body(a, end)
    require(node.ends[a] == end and w['target'] == 'node115'
            and sha256(body).hexdigest()[:12] == r['body'], 'SetBole extent')
    old = w['prior_candidate']
    while 'prior_candidate' in old:
        old = old['prior_candidate']
    code = bytearray(close.source(old))
    require(sha256(code).hexdigest() == old['source']['body_sha256'], 'object hash')
    ops, fields = node.operands(a, end), close.records(old)
    require(sorted(ops) == sorted(f['offset'] for f in fields), 'operand coverage')
    base = ops[158][1]
    for f in fields:
        i = f['offset']
        kind, dest = ops[i]
        delta = {40: 35*4, 104: (35+16)*4, 158: 0}.get(i)
        if delta is not None:
            require((kind, dest) == ('lea', base+delta), 'table base')
        require(f['addend'] == (delta or 0)-4 and f['width'] == 4
                and f['kind'] == {'lea': 2, 'indirect': 9, 'call': 4}[kind], 'relocation')
        symbol = dest if delta is None else base
        code[i:i+4] = struct.pack('<i', symbol + f['addend'] - a - i)
    require(code == close.source(w) == body, 'placed body')
    for i in ops:
        code[i] ^= 1
        require(code != body, 'corrupt operand')
        code[i] ^= 1
    return ops


def inventories(rows):
    for task, owner in [('001', 'risk'), ('006', 'orderbook'), ('010', 'exchange')]:
        folder = BASE/f'RE-{task}-node115-{owner}-binary-inventory'
        with (folder/'inventory.tsv').open() as f:
            decisions = {int(r['start'], 16): r for r in csv.DictReader(f, delimiter='\t')}
        for a, r in rows.items():
            if r['owner_on_main'] == owner:
                d = decisions[a]
                require((d['decision'], d['rule'], d['bytes']) == ('other:action-wire', 'R1', r['bytes']),
                        'inventory '+hex(a))


def main():
    check_manifest()
    node, windows, image = close.Node(), close.registry(), x.load_image(expected=SHA)
    print(SHA)
    rows = scope()
    inventories(rows)
    size = count = slots = fields = 0
    for a, r in sorted(rows.items()):
        w = windows[a]
        ops = compare(node, w, r)
        names = KEYS[r['type']].encode().split(b',')
        *jumps, table = [t for k, t in ops.values() if k == 'lea']
        require(r['shows'] == f'array:{table:#x}='+KEYS[r['type']], 'name reference')
        for i, key in enumerate(names):
            t = table+16*i
            ptr = node.dynamic[t][1]
            require(node.body(ptr, ptr+len(key)) == key and
                    node.body(t+8, t+16) == struct.pack('<Q', len(key)), 'variant')
        lengths = [3, 1, 2] if len(jumps) == 3 else [1] if jumps else []
        for length, jump in zip(lengths, jumps, strict=True):
            letters = [key[0] for key in names if len(key) == length]
            n = max(letters)-min(letters)+1
            targets = struct.unpack(f'<{n}i', node.body(jump, jump+4*n))
            starts = {i.address for i in node.md.disasm(node.body(a, node.ends[a]), a)}
            require(all(jump+off in starts for off in targets), 'jump table')
            slots += n
        error, = [t for k, t in ops.values() if k == 'call' and t != 0x63f0a50]
        methods = [node.dynamic[t][1] for k, t in ops.values() if k == 'indirect']
        require(methods in ([], [0x141ca00, 0x635de30, 0x635de30]), 'runtime calls')
        trials = replay(image, a, names, table, error, bool(methods))
        print(hex(a), r['type'], 'visit_bytes' if methods else 'visit_str', hex(table), hex(error),
              w['end']-a, len(ops), trials, 'cases', flush=True)
        count += trials
        size += w['end']-a
        fields += len(ops)
    states = close.unwind_states(node)
    require(all(states[a] == 'equal' for a in rows), 'unwind')
    print(len(rows), 'equal frames', size, 'bytes', fields, 'fields', slots, 'slots', count, 'cases')


if __name__ == '__main__':
    main()
