"""Compare record drops and their statically bound map, row and Arc calls."""
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, 'research/work-items/RE-001-node115-bound-fields')
from rebuild import Target, a, compare, refs, sha, uw
from slots import recover

FREE, DB, HUB, PANIC, RESUME, UNWRAP = 0x64df4a0, 0x64e20f0, 0x64e6ec8, 0x64df4c0, 0x63f0a50, 0x64df830
GOT = {FREE: 0x635de30, DB: 0x1697b60, HUB: 0x457c3f0, PANIC: 0x1680cab, UNWRAP: 0x1680c10}
SHARED = {FREE: '_rjem_sdallocx', DB: '9drop_slow', HUB: '9drop_slow',
          PANIC: 'panic_in_cleanup', RESUME: '_Unwind_Resume', UNWRAP: 'unwrap_failed'}
# The two roots use distinct descriptor tables and sets of calls.
PAIRS = [
    (0x2a1ac50, 0x64452b8, 0x29ed6a0, 0x282bd80, 0x282bd30, 0x29ed880,
     0x29e2cf0, 0x29e3dc0, 0x29e5ca0, 0x246e590, 0x2471a30, 0x247e4e0, 0x2446970, 0x642fba8, 0x642fc20),
    (0x566ff20, 0x64ab728, 0x56359d0, 0x5209100, 0x52090b0, 0x5635ef0,
     0x56253f0, 0x5626c40, 0x5629b10, 0x5242a80, 0x524a160, 0x524dc50, 0x51de5a0, 0x64a36e8, 0x64a37a8)]
NEW = [0x29ed6a0, 0x457c3f0, 0x56359d0, 0x5635bb0]


def key(name):
    return name.split('.llvm.')[0]


def read_objects(path):
    funcs = {}
    for f in sorted(path.glob('record.*.rcgu.o')):
        if not f.name.startswith(('record.record.', 'record.dep.')):
            continue
        elf = uw.Object(f.read_bytes())
        for names, sec, pos, n in elf.functions():
            for name in names:
                if not any(k in name for k in ('record..', 'drop_slow', 'BTreeMap', 'dying_next', 'VecDeque')):
                    continue
                fields = [(k-pos, kind, sym, add) for k, (kind, sym, add)
                          in sorted(elf.relocations(sec).items()) if pos <= k < pos+n]
                assert key(name) not in funcs
                funcs[key(name)] = (elf, sec, pos, n, fields)
    return funcs


def location(elf, sym, addr):
    _, _, sec, pos, _ = elf.syms[sym]
    desc = elf.section(sec)[pos:pos+24]
    assert desc == t.read(addr, 24)
    kind, index, add = elf.relocations(sec)[pos]
    _, _, sc, off, _ = elf.syms[index]
    length, line, col = struct.unpack_from('<QII', desc, 8)
    file = elf.section(sc)[off+add:off+add+length]
    assert kind == 1 and file == t.read(t.relative[addr], length)
    assert file.endswith(b'/alloc/src/collections/btree/navigate.rs')
    assert (line, col) in ((600, 48), (198, 39))
    return [file.decode(), line, col]


def raw_edges(va):
    return {k: d for k, (_, d) in refs(t, va, t.body(va)).items()}


def info(va):
    return dict(start=va, end=t.fdes[va]['end'], fde=hex(t.fdes[va]['fde']),
                target_body_sha256=sha(t.body(va)))


def check(va, name, destinations, units=16):
    elf, sec, pos, n, fields = builds[units][name]
    code = elf.body(sec, pos, n)[0]
    native = t.body(va)
    rows = [dict(offset=k, width=4, kind=kind, addend=add) for k, kind, _, add in fields]
    assert n == len(native)
    result = compare(code, native, rows)
    assert result['relocation_qualified'], (hex(va), name)
    edges = refs(t, va, native)
    assert sorted(edges) == [row['offset'] for row in rows]
    assert not compare(bytes([code[0]^1])+code[1:], native, rows)['relocation_qualified']
    links = []
    symbols = {}
    for (k, kind, sym, add), dst in zip(fields, destinations, strict=True):
        ins, found = edges[k]
        symbol = key(elf.symbol(sym))
        assert found == dst and add == -4 and code[k:k+4] == bytes(4)
        assert kind == (9 if dst in GOT else 2 if dst in locs else 4)
        assert ins.mnemonic in (("lea",) if kind == 2 else ("call", "jmp", "mov") if dst == FREE or (va == 0x392e540 and dst == DB) else ("call", "jmp"))
        assert symbols.setdefault(dst, symbol) == symbol
        link = dict(site=hex(ins.address), instruction=ins.bytes.hex(), symbol=symbol, destination=hex(dst))
        if dst in locs:
            link['location'] = location(elf, sym, dst)
        else:
            assert roles[dst] in symbol, (hex(va), symbol, hex(dst))
            if dst in GOT:
                assert t.relative[dst] == GOT[dst]
                link['pointee'] = hex(GOT[dst])
            if dst != RESUME:
                link['referent'] = info(GOT.get(dst, dst))
        links.append(link)
        bad = bytearray(native)
        bad[k] ^= 1
        assert compare(code, bad, rows)['relocation_qualified']
        assert refs(t, va, bad)[k][1] != dst
    frame, target = elf.frame(sec, pos), image.frame(va)
    gaps = uw.differences(frame, target)
    assert set(gaps) <= {'personality', 'cfa'} and frame['lsda'] == target['lsda']
    length = uw.program_end(frame['cfa'])
    assert length == uw.program_end(target['cfa']) and frame['cfa'][:length] == target['cfa'][:length]
    assert not any(frame['cfa'][length:]) and not any(target['cfa'][length:])
    if 'personality' in gaps:
        assert frame['personality'] == 'rust_eh_personality' and target['personality'] == '0x5cad7b0'
    assert 'range' in uw.differences(dict(frame, range=n-1), target)
    row = dict(**info(va), units=units, symbol=name, source_body_sha256=sha(code),
               comparison=result, relocations=rows, bindings=links, unwind=target, model_unwind=frame)
    if va in NEW:
        candidates = [v for v, f in t.fdes.items() if f['end']-v == n]
        matches = sorted(v for v in candidates if compare(code, t.body(v), rows)['relocation_qualified'])
        bound = [v for v in matches if raw_edges(v) == raw_edges(va)]
        assert bound == [va]
        row.update(peers=len(candidates), matches=list(map(hex, matches)), bound=list(map(hex, bound)))
        print('peers', len(candidates), row['matches'], 'bound', row['bound'])
    print(hex(va), units, n, result['raw_equal_bytes'], result['non_relocation_bytes'], len(fields), gaps)
    assert va not in records
    records[va] = (row, code)
    return symbols


assert __debug__ and sys.argv[2:] in ([], ['--write'])
t = Target()
assert sha(t.data) == a.SHA and a.imports(t)[RESUME] == '_Unwind_Resume'
image = uw.Image(t.data)
builds = {n: read_objects(Path(sys.argv[1])/str(n)) for n in (16, 2, 'rows', 'engine')}
parent, = [k for k in builds[16] if 'drop_in_place$LT$record..Record$GT$' in k]
bad = builds[2][parent]
assert bad[3] == 465 and bad[4][7][0] == 175
assert builds[16][parent][4][7][0] == 242
wrong = bad[0].body(*bad[1:4])[0]
print('node #115', a.SHA, '2 CGU parent rejected', sha(wrong))
records, tables, writers = {}, [], []
for root, slot, va, visit, ctor, writer, b, c, history, ma, mb, mc, nxt, l1, l2 in PAIRS:
    assert recover(t, root)[0] == (0, hex(slot))
    assert t.read(slot,40) == struct.pack('<5Q', 0, 6976, 8, 0, 0)
    assert {k-slot:v for k,v in t.relative.items() if slot<=k<slot+40} == {0:va,24:visit,32:ctor}
    assert [k for k,v in t.relative.items() if v==va] == [slot]
    site, = [i for i, d in refs(t,root,t.body(root)).values() if d == slot]
    assert site.address == root+22 and site.mnemonic == 'lea'
    tables.append(dict(root=info(root), site=hex(site.address), instruction=site.bytes.hex(),
                       descriptor=hex(slot), layout=[6976,8], drop=hex(va), visit=info(visit), fresh=info(ctor)))
    locs = {l1,l2}
    roles = {**SHARED, writer:'record..Writer', b:'record..Row', c:'record..Row', history:'record..History',
             ma:'BTreeMap', mb:'BTreeMap', mc:'BTreeMap', nxt:'dying_next'}
    s = check(va, parent, [FREE, DB, writer, ma, b, c, HUB, FREE, nxt, writer, ma, b, PANIC,
                            c, HUB, history, RESUME, PANIC, PANIC])
    assert s[b] != s[c] and s[DB] != s[HUB]
    assert not compare(wrong, t.body(va), records[va][0]['relocations'])['relocation_qualified']
    trees = {ma:s[ma]}
    for child, tree in [(b,mb),(c,mc)]:
        sub = check(child, s[child], [FREE, DB, writer, tree, writer, tree, RESUME, PANIC])
        assert sub[writer] == s[writer] and sub[DB] == s[DB]
        trees[tree] = sub[tree]
    assert check(history, s[history], [FREE,nxt])[nxt] == s[nxt]
    for addr, tree in trees.items():
        check(addr, tree, [FREE]*4+[l1,UNWRAP], 2)
    check(nxt, s[nxt], [FREE]*4+[l1,UNWRAP,l2,UNWRAP], 2)
roles.update({0x392e540:'BTreeMap', 0x3907b70:'dying_next', 0x38f3ad0:'DropGuard'})
hub = check(GOT[HUB], s[HUB], [FREE,0x392e540,FREE,FREE,RESUME])
nested = check(0x392e540, hub[0x392e540], [0x3907b70,DB,0x3907b70,0x38f3ad0,RESUME,PANIC])
assert nested[DB] == s[DB]
assert builds[2][s[HUB]][3] == 307
assert len(records) == 18
# Scan every equal-length FDE. Require the shared row code, then resolve
# its own writer and tree, including both of their exceptional call sites.
sample = records[0x56253f0][0]
body = records[0x56253f0][1]
family = sorted(v for v,f in t.fdes.items() if f['end']-v == 153
                and compare(body,t.body(v),sample['relocations'])['relocation_qualified'])
assert len(family) == 31
models = {}
for name, (elf,sec,pos,n,fields) in builds['rows'].items():
    if 'record..Row' in name and n == 153:
        sym, = [sym for k,kind,sym,add in fields if k == 85]
        tree = key(elf.symbol(sym))
        assert tree not in models
        models[tree] = name
assert len(models) == 4
seen = set()
for va in family:
    edge = raw_edges(va)
    writer, tree = edge[60], edge[85]
    assert edge[112] == writer and edge[135] == tree
    if writer not in seen:
        seen.add(writer)
        outer = {360:writer, 161:raw_edges(writer).get(13), 163:raw_edges(writer).get(21)}[len(t.body(writer))]
        assert list(raw_edges(outer).values())[:3] == [0x14c3950, 0x1533e80, 0x14c4d00]
        assert 0x64e10a0 in raw_edges(writer).values() and t.relative[0x64e10a0] == 0x1570bf0
        writers.append([dict(**info(w), edges=raw_edges(w)) for w in sorted({writer,outer})])
    assert len(t.body(tree)) == 849
    candidates = []
    for symbol in models:
        elf,sec,pos,n,fields = builds['rows'][symbol]
        rows = [dict(offset=k,width=4,kind=kind,addend=add) for k,kind,sym,add in fields]
        if n==849 and compare(elf.body(sec,pos,n)[0],t.body(tree),rows)['relocation_qualified']:
            candidates.append(symbol)
    model, = candidates
    roles.update({writer:'record..Writer',tree:'BTreeMap'})
    if tree not in records:
        loc = raw_edges(tree)[835]
        locs.add(loc)
        check(tree,model,[FREE]*4+[loc,UNWRAP],'rows')
    assert records[tree][0]['symbol'] == model
    if va not in records:
        sub = check(va,models[model],[FREE, DB, writer, tree, writer, tree, RESUME, PANIC],'rows')
        assert sub[tree] == model
    assert records[va][0]['symbol'] == models[model]
assert len(seen)==9 and len(records)==50
print('row drops',len(family),'writers',len(seen),'tree shapes',len(models))
# The 9,944-byte object contains the record at offset zero. Check its
# three dynamically dispatched Bytes drops in addition to all object fields.
outer, table, record = 0x5635bb0, 0x64a8520, 0x56359d0
assert t.read(table,40) == struct.pack('<5Q',0,9944,8,0,0)
assert {k-table:v for k,v in t.relative.items() if table<=k<table+40} == {
    0:outer,24:0x566ff20,32:0x566fe80}
assert [k for k,v in t.relative.items() if v == outer] == [table]
assert [o for o,d in recover(t,0x566ff20)] == [
    0,6976,7880,8824,9936,9768,9792,9937,9880,9848,9938,9904,9816,7864,9939]
roles.update({record:'record..Record', 0x562b310:'record..Body', 0x5638a00:'record..Context',
              0x5245880:'BTreeMap', 0x51dcbd0:'dying_next', 0x585ee30:'VecDeque',
              0x5635980:'record..WithHeight', 0x5641f90:'record..Token', 0x5643b50:'record..Transfers',
              0x5623d30:'record..Token', 0x57dbcc0:'VecDeque'})
engine, = [k for k in builds['engine'] if 'drop_in_place$LT$record..Engine$GT$' in k]
calls = check(outer,engine,[record,0x562b310,0x5638a00,0x5638a00,FREE,FREE,0x5245880,FREE,
                            0x51dcbd0,0x585ee30,FREE,FREE,RESUME,0x562b310,PANIC,0x5635980,
                            0x5638a00,0x5638a00,FREE,0x5641f90,FREE,0x5245880,0x5643b50,
                            PANIC,0x5623d30,RESUME,PANIC],'engine')
indirect = [(hex(i.address), i.bytes.hex()) for i in t.disassemble(outer,t.body(outer))
            if i.mnemonic=='call' and i.op_str=='qword ptr [rax + 0x20]']
assert [v for v,_ in indirect] == ['0x5635bdf','0x5635c81','0x5635ec0']
records[outer][0].update(descriptor=hex(table), bytes_dispatch=indirect)
assert calls[record] == parent
e,sec,pos,n,fields = builds['engine'][parent]
assert e.body(sec,pos,n)[0] == records[record][1]
assert [(k,kind,key(e.symbol(sym)),add) for k,kind,sym,add in fields] == [
    (r['offset'],r['kind'],b['symbol'],r['addend'])
    for r,b in zip(records[record][0]['relocations'],records[record][0]['bindings'],strict=True)]
for dest, expected in [
    (0x5635980,[0x562b310,0x562b310,RESUME,PANIC]),
    (0x5641f90,[FREE,FREE,RESUME,PANIC]),
    (0x5643b50,[FREE,0x51dcbd0]),
    (0x5623d30,[0x585ee30,FREE,FREE,RESUME]),
    (0x585ee30,[PANIC,0x57dbcc0,RESUME,PANIC,PANIC])]:
    for child, name in check(dest,calls[dest],expected,'engine').items():
        if child in calls:
            assert calls[child] == name
doc = dict(target_sha256=a.SHA, tables=tables, writers=writers, records=[], prior=[])
bodies = bytearray()
for va in sorted(records):
    row, code = records[va]
    if va in NEW:
        row['source_offset'] = len(bodies)
        bodies.extend(code)
        doc['records'].append(row)
    else:
        row['object_hex'] = code.hex()
        doc['prior'].append(row)
print('new', len(NEW), len(bodies), 'prior', len(doc['prior']), 'bytes', sum(len(records[v][1]) for v in records))
for fn, data in [('bodies.bin', bodies), ('census.json', json.dumps(doc, default=bytes.hex, indent=2, sort_keys=True).encode()+b'\n')]:
    if sys.argv[2:]:
        (HERE/fn).write_bytes(data)
    assert (HERE/fn).read_bytes() == data, fn
