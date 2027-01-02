"""Trace the three CStaking dispatch tables outside the seven-component inventory."""
import csv
import json
from pathlib import Path
import struct
import sys
from collections import Counter

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent
sys.path[:0] = [str(ITEMS/'RE-008-staking-cstaking-map'),
                str(ITEMS/'RE-001-node115-seven-component-closure')]
import verify as v
from hip3 import base, compare, resolve, sha
import closure

JSON = [
    ('low70', 0x1e91e20, 0x1d793e0, 0x2ba7990, 0x5cf260, 0x2e31fb0),
    ('high70', 0x4004910, 0x3ef45b0, 0x3bd5b00, 0x7bec68, 0x46f32c0),
]


def edge(t, g, parent, child):
    site, = [pc for b,k,pc in g.sites[parent] if b == child and k == 'call']
    if not (t.read(site, 1) == b'\xe8'):
        raise AssertionError()
    if not (resolve(t, site+1) == child != resolve(t, site+2)):
        raise AssertionError()
    if not (child in t.fde and child+1 not in t.fde and site+5 <= t.fde[parent]):
        raise AssertionError()
    return [hex(parent), hex(site), t.read(site, 5).hex(), hex(child)]


def dispatch(code, start, table, read, callee, error):
    ops = v.instructions(code, start)
    if not (len(table) == len(set(table)) == 27 and set(table) <= ops.keys()):
        raise AssertionError()
    refs, diagnostics = [], {}
    for pc,q in ops.items():
        if q.mnemonic == 'lea' and 'rip' in q.op_str:
            refs.append(q)
        if q.mnemonic != 'call' or callee(q) != error:
            continue
        key, _, tmp = refs[-3:]
        store = ops[key.address+key.size]
        size = ops[store.address+store.size]
        if not (size.mnemonic == store.mnemonic == 'mov'):
            raise AssertionError()
        n = int(size.op_str.split(', ')[1], 0)
        kind, = [k for k,b in v.FORMATS.items() if read(tmp,len(b)) == b]
        if not (key.address not in diagnostics and 1 <= n <= 64):
            raise AssertionError()
        diagnostics[key.address] = (read(key,n).decode(), kind, pc-start)
    if not (Counter(k for _,k,_ in diagnostics.values()) == {'duplicate':26,'missing':17}):
        raise AssertionError()
    def nxt(q):
        return ops[q.address+q.size]
    rows = []
    for index,pc in enumerate(table):
        q = ops[pc]
        row = dict(index=index, offset=pc-start, name='?')
        if index < 26:
            if q.mnemonic == 'lea':
                q = nxt(q)
            if not (q.mnemonic == 'cmp'):
                raise AssertionError()
            q = nxt(q)
            if not (q.mnemonic in ('je','jne')):
                raise AssertionError()
            dest = int(q.op_str,16)
            name,kind,diagnostic = diagnostics[dest]
            if not (kind == 'duplicate'):
                raise AssertionError()
            row.update(name=name, duplicate=dest-start, custom=diagnostic,
                       guard=code[pc-start:q.address+q.size-start].hex())
            q = nxt(q)
        # Skip the whitespace loop, take the non-space branch, accept ':'.
        for _ in range(18):
            if q.mnemonic == 'bt':
                break
            q = nxt(q)
        if not (q.mnemonic == 'bt'):
            raise AssertionError()
        q = nxt(q)
        if not (q.mnemonic == 'jae'):
            raise AssertionError()
        q = ops[int(q.op_str,16)]
        if not (q.mnemonic == 'cmp' and q.op_str.endswith('0x3a')):
            raise AssertionError()
        row['colon'] = q.address-start
        q = nxt(q)
        if not (q.mnemonic == 'jne'):
            raise AssertionError()
        q = nxt(q)
        if not (q.mnemonic == 'test'):
            raise AssertionError()
        q = nxt(q)
        if not (q.mnemonic == 'je'):
            raise AssertionError()
        q = nxt(q)
        for _ in range(18):
            if q.mnemonic == 'call' or q.mnemonic.startswith('j'):
                break
            q = nxt(q)
        if not (q.mnemonic == 'call'):
            raise AssertionError()
        row.update(call=q.address-start, raw=q.bytes.hex(), callee=callee(q))
        rows.append(row)
    keys = {r['name'] for r in rows[:-1]}
    if not (len(keys) == 26 and v.OPTIONAL <= keys):
        raise AssertionError()
    missing = {n:off for n,k,off in diagnostics.values() if k == 'missing'}
    if not (missing.keys() == keys - v.OPTIONAL):
        raise AssertionError()
    return dict(rows=rows, missing=missing)


def json_build(label):
    folder = Path('work/json5')/label/'x86_64-unknown-linux-gnu/release/deps'
    objects = [base.Obj(path) for path in base.objects(folder,'alt_state_decode')]
    funcs = {f[0]:(o,f) for o in objects for f in o.funcs}
    (obj,f), = [(o,f) for name,(o,f) in funcs.items() if '8CStaking' in name
                and '9visit_map' in name and '9MapAccess' in name and '7StrRead' in name]
    rel = {x:(k,s,d) for x,k,s,d in f[2]}
    k,s,d = rel[256]
    if not ((k,d) == (2,-4)):
        raise AssertionError()
    jumps = obj.relocs[s['st_shndx']]
    if not (sorted(jumps) == list(range(0,108,4))):
        raise AssertionError()
    table = []
    for x,(k,s,d) in sorted(jumps.items()):
        if not (k == 2 and s['st_shndx'] == f[3]):
            raise AssertionError()
        table.append(s['st_value']+d-x)
    defined = {s.name:(o,s) for o in objects for s in o.st.iter_symbols()
               if s.name and isinstance(s['st_shndx'],int)}
    def read(q,n):
        k,s,d = rel[v.field(q)]
        if not (k == 2):
            raise AssertionError()
        owner,s = (obj,s) if isinstance(s['st_shndx'],int) else defined[s.name]
        sec,pos,_ = owner.referent(s,d+4)
        return owner.bytes(sec)[pos:pos+n]
    def callee(q):
        k,s,d = rel[v.field(q)]
        if not (k in (4,9) and d == -4):
            raise AssertionError()
        return s.name or obj.sections[s['st_shndx']].name.removeprefix('.text.')
    er, = {s.name for k,s,d in rel.values() if '6custom' in s.name and '9Arguments' in s.name}
    return funcs, (obj,f), dispatch(f[1],0,table,read,callee,er)


def jump_table(t, addr, n):
    return [addr+x for x in struct.unpack(f'<{n}i', t.read(addr,4*n))]


def inspect_json(t,g,case,suffix):
    label,parent,a,key,addr,error = case
    funcs,pair,built = json_build(label+suffix)
    code = t.read(a,t.fde[a]-a)
    if not (g.referrers(a) == {parent}):
        raise AssertionError()
    edges = [edge(t,g,parent,a),edge(t,g,a,key)]
    table = jump_table(t,addr,27)
    ref, = [pc for b,k,pc in g.sites[a] if b == addr and k == 'ref']
    if not (resolve(t,ref+3) == addr):
        raise AssertionError()
    def check(jumps):
        r = dispatch(code,a,jumps,lambda q,n:t.read(v.destination(q),n),v.destination,error)
        if not ([x['name'] for x in r['rows']] == [x['name'] for x in built['rows']]):
            raise AssertionError()
        return r
    native = check(table)
    v.rejected(lambda: check(table[:-1]))
    v.rejected(lambda: check(table[:24]+[table[25],table[24],table[26]]))
    outer = compare(t,a,pair)
    if not (outer['result'] == 'extent mismatch'):
        raise AssertionError()
    helpers = {}
    for x,y in zip(native['rows'],built['rows'],strict=True):
        b,sym = x['callee'],y['callee']
        if not (t.read(a+x['call'],1) == b'\xe8' and resolve(t,a+x['call']+1) == b):
            raise AssertionError()
        if not (b in t.fde):
            raise AssertionError()
        result = compare(t,b,funcs[sym])
        if result['result'] == 'qualified':
            _,f = funcs[sym]
            result['fields'] = base.rows_for(f)
            corrupt = bytes([f[1][0]^1])+f[1][1:]
            if not (not base.byte_progress.compare(corrupt,t.read(b,len(corrupt)),result['fields'])['relocation_qualified']):
                raise AssertionError()
        if not (helpers.setdefault(hex(b),result) == result):
            raise AssertionError()
    return dict(outer=outer, edges=edges, table=hex(addr), table_site=hex(ref),
                built=built, native=native, helpers=helpers)


def inspect_rmp(t,g,suffix):
    code,built,functions = v.compiled(Path('work/rmps13'+suffix+'/objects'))
    if not (code == (ITEMS/'RE-008-staking-cstaking-map/bodies.bin').read_bytes()):
        raise AssertionError()
    parent,a,table = 0x49e3700,0x48045b0,0x7f1b74
    raw = t.read(a,t.fde[a]-a)
    if not (len(raw) == 21490 != len(code) and g.referrers(a) == {parent}):
        raise AssertionError()
    if not (resolve(t,a+255) == table):
        raise AssertionError()
    tables = [jump_table(t,va,n) for va,n in [(table-972,225),(table-72,18),(table,27)]]
    def check(jumps):
        r = v.inspect(raw,a,jumps,lambda q,n:t.read(v.destination(q),n),0x4892290,v.destination)
        if not (v.signature(r) == v.signature(built)):
            raise AssertionError()
        return r
    r = check(tables)
    v.rejected(lambda:check(tables[:-1]+[tables[2][:-1]]))
    wrong = tables[2].copy()
    wrong[24], wrong[25] = wrong[25], wrong[24]
    v.rejected(lambda:check(tables[:-1]+[wrong]))
    edges = [edge(t,g,parent,a),edge(t,g,a,0x5474570)]
    binding = {built['unknown']['edge']:r['unknown']['edge']}
    if not (r['unknown']['edge'] == 0x4a47c50):
        raise AssertionError()
    for x,y in zip(built['keys'],r['keys'],strict=True):
        if x['reader'] is None:
            continue
        sym = built['calls'][x['reader']]
        b = r['calls'][y['reader']]
        if not (binding.setdefault(sym,b) == b):
            raise AssertionError()
    if not (len(binding) == len(set(binding.values())) == len(functions) == 20):
        raise AssertionError()
    helpers = {}
    for name,b in binding.items():
        fn = functions[name]
        result = v.compare_helper(t,b,fn)
        if result['masked_equal']:
            changed = list(fn)
            changed[1] = bytes([fn[1][0]^1])+fn[1][1:]
            if not (not v.compare_helper(t,b,changed)['masked_equal']):
                raise AssertionError()
        result.update(symbol=name,end=hex(t.fde[b]))
        helpers[hex(b)] = result
    return dict(outer=dict(start=hex(a),end=hex(t.fde[a]),length=len(code),
                           source_sha256=sha(code),target_sha256=sha(raw),result='extent mismatch'),
                edges=edges,table=hex(table),native=r,helpers=helpers)


def expected(t,g,a,site,table,method):
    if not ((table,'ref',site) in map(tuple,g.sites[a]) and resolve(t,site+3) == table):
        raise AssertionError()
    if not (t.rel[table+24] == method and t.rel.get(table+25) != method):
        raise AssertionError()
    raw = t.read(method,t.fde[method]-method)
    name = b'struct PendingWithdrawals'
    if not (len(raw) == 25 and raw[11:14] == b'\x48\x8d\x35'):
        raise AssertionError()
    if not (raw[18:] == b'\xba\x19\x00\x00\x00\xff\xe0'):
        raise AssertionError()
    addr = resolve(t,method+14)
    if not (t.read(addr,len(name)) == name != t.read(addr+1,len(name))):
        raise AssertionError()
    return dict(site=hex(site),table=hex(table),slot=hex(table+24),method=hex(method),
                code=raw.hex(),name=hex(addr),text=name.decode())


def main():
    if not __debug__:
        raise RuntimeError('requires assertions')
    t = base.Target()
    g = closure.Graph(t.raw,'--cache' in sys.argv)
    output = dict(target_sha256=base.SHA,visitors={})
    r = inspect_rmp(t,g,'a')
    if not (r == inspect_rmp(t,g,'b')):
        raise AssertionError()
    output['visitors']['0x48045b0'] = r
    keys = [x['key'] for x in r['native']['keys']]
    print('MessagePack',sum(h['masked_equal'] for h in r['helpers'].values()),'of',len(r['helpers']))
    for case,proof in zip(JSON, [(0x1ea05e0,0x1ea165e,0x6424fb0,0x2773350),
                                 (0x404eaa0,0x404fbc7,0x6480740,0x36cd230)],strict=True):
        result = inspect_json(t,g,case,'')
        if not (result == inspect_json(t,g,case,'b')):
            raise AssertionError()
        rows = result['native']['rows'][:-1]
        if not ([x['name'] for x in rows] == keys):
            raise AssertionError()
        if not (rows[18]['name'] == 'pending_withdrawals' and rows[18]['callee'] == proof[0]):
            raise AssertionError()
        result['pending'] = expected(t,g,*proof)
        helpers = result['helpers']
        print(hex(case[2]), Counter(h['result'] for h in helpers.values()))
        output['visitors'][hex(case[2])] = result
    data = json.dumps(output,indent=1,sort_keys=True)+'\n'
    if '--write' in sys.argv:
        (HERE/'records.json').write_text(data)
    if not ((HERE/'records.json').read_text() == data):
        raise AssertionError()


if __name__ == '__main__':
    main()
