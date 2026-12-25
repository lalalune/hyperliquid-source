"""RE-006. Static link of the #115 BookOrder and OrderDescription writers."""
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ITEMS = Path('research/work-items')
REL = str(ITEMS/HERE.name)
PREFIX = 'node115-re006-payload-'
sys.path.insert(0, str(ITEMS/'RE-006-book-fields-391a120'))
from fields import BASE, census, digest, edge, rel

CF = runpy.run_path(str(ITEMS/'RE-006-twap-duration-391ac90/writers.py'))
BOOK, DESC = 0x51953f0, 0x5193ec0
RMP, VARIANT, CORE = 0x5195dd0, 0x520b570, 0x5196200
TWINS = (0x5194cf0, 0x5195070)
SITES = {BOOK: ('BookOrder', 1143), DESC: ('OrderDescription', 1773)}


def functions(run):
    root = Path('work/i91/payload')/run
    objects = sorted(root.glob('trading_state_encoders_one-*.trading_state_encoders_one.*.rcgu.o'))
    assert len(objects) == 16
    return {n:(p,body,rows) for p in objects
            for n,(_,_,body,rows) in BASE.functions(str(p)).items()}


def matches(t, raw, fields):
    for d in t.bylen[len(raw)]:
        data = bytearray(t.read(d, len(raw)))
        for i,*_ in fields:
            data[i:i+4] = bytes(4)
        if data == raw:
            yield d


def table(t, obj, fn, sym):
    # Each entry is S + A - P, S is the start of the function.
    sh = sym['st_shndx']
    assert obj.bytes(sh) == bytes(44)
    offsets = []
    for pos, (kind, s, add) in sorted(obj.relocs[sh].items()):
        assert s['st_shndx'] == fn[3] and kind == 2 and pos == 4*len(offsets)
        offsets.append(add-pos)
    assert len(set(offsets)) == len(offsets) == 11
    assert all(0 <= k < len(fn[1]) for k in offsets)
    v,off,n,_ = t.sec['.rodata']
    candidates = []
    for p in range(off,off+n-43,4):
        if struct.unpack_from('<i', t.raw, p)[0] != DESC + offsets[0] - (v+p-off):
            continue
        base = v+p-off
        data = struct.pack('<11i', *(DESC+k-base for k in offsets))
        if data == t.read(base,44):
            candidates.append(base)
    addr, = candidates
    print('dispatch', hex(addr), offsets, t.read(addr,44).hex())
    return addr


def symbol(obj, s):
    return s.name or obj.sections[s["st_shndx"]].name.removeprefix(".text.")


def field_helpers(t, funcs, fn, obj):
    result = {}
    for (i,k,s,_), lit, call, key in zip(
            [r for r in fn[2] if r[0] in (0x2ff,0x317,0x332)],
            (0x1d,0x14,0x21), (0x2a,0x24,0x37), b'tco', strict=True):
        name = symbol(obj,s)
        assert k == 4 and "serialize_field" in name
        _,raw,rows = funcs[name]
        pool = list(matches(t, raw, rows))
        selected, = [d for d in pool if rel(t,d+call) == rel(t,RMP+0x100)
                     and t.read(rel(t,d+lit),1) == bytes([key])
                     and (key != ord("o") or rel(t,d+lit) == rel(t,0x518f830+0x82))]
        print('field', chr(key), len(raw), len(pool), hex(selected))
        result[i] = selected
    assert edge(t,result[0x317],0x3c,'jmp') == RMP
    return result


def bindings(t, a, obj, fn, funcs):
    if a == BOOK:
        # Slots from the surrounding core, address writer and Entry wrappers.
        plan = keys(t,(0xc8,0x112,0x15c,0x1b7,0x205,0x261,0x2a5))
        plan.update({0x6f:rel(t,RMP+0x9a),0xab:rel(t,RMP+0xd5),
                     0x2ca:rel(t,0x51a6310+0xe4),0x2dc:edge(t,0x51a6310,0xf3),
                     0x401:rel(t,RMP+0x3b2),0x468:rel(t,RMP+0x416)})
        assert t.read(plan[0x2ca],7) == b'Address'
        for i,peer in [(0xd5,0x100),(0xf0,0x11a),(0x190,0x1c3)]:
            sym, = [s.name for x,k,s,_ in fn[2] if x == i]
            assert sym
            plan.update({x:rel(t,RMP+peer) for x,k,s,_ in fn[2] if s.name == sym})
        for parent in (0x5301f40,0x5303bf0):
            assert edge(t,parent,0x58) == a
            for i,j in [(0xd5,0x43),(0x401,0xb3),(0x468,0x121)]:
                assert edge(t,parent,j-1) == plan[i]
        plan.update(field_helpers(t,funcs,fn,obj))
    else:
        assert edge(t,RMP,0x223) == VARIANT
        for parent in (CORE,0x5196660):
            assert edge(t,parent,0x24e) == a and t.read(rel(t,parent+0x1fb),1) == b'd'
        plan = {i:rel(t,VARIANT+j) for i,j in zip(
            (0x43,0x6e,0x16f,0x19a,0x1c5,0x1f0,0x21b,0x243,0x26b,0x293,0x2f0),
            (0x54,0x84,0x10e,0x124,0x137,0x14a,0x15d,0x170,0x183,0x196,0xbb), strict=True)}
        assert b''.join(t.read(d,1) for d in plan.values()) == b'lSTtdmsvzbw'
        assert fn[2][0][:2] == (0x14,2)
        plan[0x14] = table(t,obj,fn,fn[2][0][2])
        plan[0x6e3] = rel(t,CORE+0x454)
        for i,k,s,_ in fn[2]:
            if k == 4:
                if 'do_reserve_and_handle' in symbol(obj,s):
                    plan[i] = edge(t,CORE,0x3b0)
                elif 'str_contents' in symbol(obj,s):
                    plan[i] = edge(t,0x5193630,0x6b)
                else:
                    assert '5write' in symbol(obj,s)
                    plan[i] = edge(t,0x506c280,0x4f)
            if k == 9:
                plan[i] = rel(t,0x506c280+0x7a) if s.name == 'memcpy' else rel(t,CORE+0x45a)
        assert t.rel[plan[0x6e9]] in t.fde
        slot = plan[0xed]
        dynamic = subprocess.check_output(['readelf','-rW','artifacts/node/115/hl-node'],text=True)
        assert any(line.startswith(f'{slot:016x} ') and 'GLOB_DAT' in line and ' memcpy@' in line
                   for line in dynamic.splitlines())
    assert set(plan) == {r[0] for r in fn[2]}
    return plan


def keys(t, fields):
    anchor = rel(t,CORE+0x144)
    data = t.read(anchor,512)
    context = b'iresting_szOorig_szPpriority_rateutimestamp'
    assert data.count(context) == 1
    i = anchor + data.index(context)
    sources = (rel(t,0x5193b10+0xed),rel(t,0x51981a0+0x12d),i,anchor,
               i+context.index(b'O'),i+context.index(b'P'),i+context.index(b'u'))
    assert b''.join(t.read(d,1) for d in sources) == b'pnirOPu'
    return dict(zip(fields,sources,strict=True))


def json_plans(t,a):
    assert edge(t,(0x591d9c0,0x591e1a0)[TWINS.index(a)],0x172) == a
    plan = keys(t,(0x59,0xe4,0x119,0x153,0x18d,0x1c6,0x1ef))
    for x,y in [(0x126,0x151),(0x1fc,0x18a),(0x280,0x79),(0x2d4,0x368),
                (0x2f0,0x384),(0x31a,0x3b1),(0x32d,0x3cb),(0x334,0x3d2),
                (0x33f,0x3dd),(0x35a,0x3f8),(0x36d,0x454),(0x373,0x45a)]:
        plan[x] = rel(t,CORE+y)
    for x,peer,y in [(0x69,0x5193b10,0xfd),(0xf1,0x5193b10,0x135),
                     (0x160,0x5191d20,0x67),(0x19a,0x5191ae0,0x67),
                     (0x264,0x519fe70,0xf5),(0x2b7,0x518f830,0x82),
                     (0x2c7,0x518f830,0x92)]:
        plan[x] = rel(t,peer+y)
    for x,n,key,val,sz in [(0x1d3,355,0x13,0x63,321),(0x28d,233,12,0x73,470),
                            (0x29e,201,0x21,0x5b,1118)]:
        pool = [d for d in t.bylen[n] if rel(t,d+key)==plan[0x1fc]
                and rel(t,d+val)+sz==t.fde.get(rel(t,d+val))]
        for d in pool:
            assert edge(t,d,key-1) == plan[0x1fc] and edge(t,d,val-1) == rel(t,d+val)
        print('graph',n,sz,[(hex(d),hex(rel(t,d+val))) for d in pool])
        if x == 0x29e:
            assert len(pool)==2 and {rel(t,d+val) for d in pool} == {CORE,0x5196660}
            return [plan | {x:d} for d in pool]
        plan[x], = pool


def place(raw,a,rows,plan):
    assert set(plan) == {r['offset'] for r in rows}
    out = bytearray(raw)
    for r in rows:
        i = r['offset']
        assert r['addend'] == -4 and r['type'] in (2,4,9)
        assert raw[i:i+4] == bytes(4)
        struct.pack_into('<i',out,i,plan[i]+r['addend']-a-i)
    return bytes(out)


def reject_lookalikes(t, fs):
    # Two unrelated writers have the same instruction skeleton.
    name, = [n for n,(_,b,_) in fs.items() if 'book..PriorityKey$' in n and len(b)==281]
    p,body,rows = fs[name]
    obj = census.Obj(p)
    fn, = [f for f in obj.funcs if f[0]==name]
    for a in (0x28e6be0,0x2d42fa0):
        assert a in matches(t,body,rows)
        bad = census.operand_check(t,obj,fn,a)[1]
        assert {i for i,_ in bad} == {0x3e,0x60}
        print('rejected PriorityKey',hex(a),bad)


def checks(t,ct,a,fs):
    label,n = SITES[a]
    assert t.fde[a] == a+n
    target = t.read(a,n)
    candidates = sorted((name,p) for name,(p,raw,_) in fs.items()
                        if 'book..'+label+'$' in name and '9serialize' in name and len(raw)==n)
    assert len(candidates)==(1 if a==DESC else 2)
    records = []
    for name,p in candidates:
        obj = census.Obj(p)
        fn, = [f for f in obj.funcs if f[0]==name]
        raw = fn[1]
        CF['frame'](ct,obj,fn,a)
        rows = census.rows_for(fn)
        assert not census.operand_check(t,obj,fn,a)[1]
        for row,(_,_,s,_) in zip(rows,fn[2],strict=True):
            row['symbol'] = symbol(obj,s)
        before = census.byte_progress.compare(raw,target,rows)
        assert before['relocation_qualified']
        records.append((name,raw,rows,before))
    name,raw,rows,before = records[0]
    assert all(r[1] == raw and [(x['offset'],x['type'],x['addend']) for x in r[2]] ==
               [(x['offset'],x['type'],x['addend']) for x in rows] for r in records)
    # Use the first monomorph once. Record both symbol sets and the shared code.
    obj = census.Obj(candidates[0][1])
    fn, = [f for f in obj.funcs if f[0]==name]
    plans = json_plans(t,a) if a in TWINS else [bindings(t,a,obj,fn,fs)]
    trials = [place(raw,a,rows,p) for p in plans]
    diffs = [[i for i,(x,y) in enumerate(zip(b,target,strict=True)) if x!=y] for b in trials]
    print('placement trials',hex(a),diffs)
    idx, = [i for i,d in enumerate(diffs) if not d]
    out = trials[idx]
    plan = plans[idx]
    if a in TWINS:
        assert diffs[1-idx] == [0x29e,0x29f]
        assert all(plans[0][i] == plans[1][i] for i in plan if i!=0x29e)
        for _,_,alt,_ in records:
            field, = [x for x in alt if x['offset']==0x29e]
            _,helper,rs = fs[field['symbol']]
            assert all(p[0x29e] in matches(t,helper,rs) for p in plans)
    for r in rows:
        i = r['offset']
        d = plan[i]
        if r['type']==4:
            assert d in t.fde
            r['callee_bytes'] = t.fde[d]-d
            if r['symbol'] in fs:
                _,helper,fields = fs[r['symbol']]
                r['object_bytes'] = len(helper)
                r['helper_matches_outside_relocations'] = (
                    len(helper)==t.fde[d]-d and d in matches(t,helper,fields))
        if r['type']==9:
            assert t.read(d,8)==bytes(8)
            r['relative'] = t.rel.get(d)
        print(hex(i),r['type'],hex(d),r.get('helper_matches_outside_relocations','-'))
    return raw,out,dict(start=a,end=a+n,fields=rows,plans=plans,selected=idx,
                        trial_mismatches=diffs,before=before,
                        symbols={r[0]:[x['symbol'] for x in r[2]] for r in records},
                        target_sha256=digest(target),raw_sha256=digest(raw))


def main():
    t = census.Target()
    ct = CF['Target']()
    print(census.SHA)
    SITES.update({a:('BookOrder',887) for a in TWINS})
    raw,linked = bytearray(),bytearray()
    records,windows = [],[]
    for mode,sites in [('wrapped',(BOOK,DESC)),('scalar',TWINS)]:
        fs = [functions(run+'-'+mode) for run in 'ab']
        for build in fs:
            reject_lookalikes(t,build)
            lengths = sorted(len(raw) for name,(_,raw,_) in build.items()
                             if 'book..BookOrder$' in name and '9serialize' in name)
            print(mode,'BookOrder lengths',lengths)
            assert 862 not in lengths
        for a in sites:
            print(mode,hex(a),hex(t.fde[a]))
            first = checks(t,ct,a,fs[0])
            assert first == checks(t,ct,a,fs[1])
            body,out,r = first
            target = t.read(a,len(out))
            assert out == target
            compare = census.byte_progress.compare
            for i in range(len(out)):
                bad = out[:i]+bytes([out[i]^1])+out[i+1:]
                assert not compare(bad,target,[])['relocation_qualified']
            for bad in (out[:-1],out+b'\0'):
                try:
                    compare(bad,target,[])
                except ValueError as e:
                    assert 'extent' in str(e)
                else:
                    raise AssertionError('wrong length accepted')
            if a in TWINS:
                assert out != t.read(TWINS[1-TWINS.index(a)],len(out))
            label = 'OrderDescription pretty JSON' if a==DESC else (
                'BookOrder MessagePack' if a==BOOK else 'BookOrder pretty JSON')
            r.update(mode=mode,offset=len(raw),relocations=[],placed_sha256=digest(out))
            records.append(r)
            windows.append(dict(id=PREFIX+f'{a:x}',label=f'{label} ({a:#x})',
                component='orderbook',target='node115',start=a,end=t.fde[a],
                target_body_sha256=digest(target),source_kind='first-party clean-room rebuild',
                boundary_basis='Complete #115 FDE, caller path, matching ThinLTO STT_FUNC and CFI',
                source=dict(path=REL+'/bodies.bin',encoding='binary',offset=len(linked),
                            body_sha256=digest(out)),evidence=REL+'/README.md',relocations=None))
            print('equal',r['before']['raw_equal_bytes'],len(out))
            raw.extend(body)
            linked.extend(out)
    print('totals',sum(r['before']['raw_equal_bytes'] for r in records),len(linked),
          'fields',sum(len(r['fields']) for r in records))
    print('rejected',len(linked),'bit flips, 8 length changes, 2 swaps, 2 alternate calls')
    def save(path,b):
        if '--write' in sys.argv:
            (HERE/path).write_bytes(b)
        assert (HERE/path).read_bytes()==b
    def dump(doc):
        return (json.dumps(doc,indent=1)+'\n').encode()
    save('raw.bin',raw)
    save('bodies.bin',linked)
    save('records.json',dump(dict(target_sha256=census.SHA,records=records)))
    save('windows.json',dump(dict(target=dict(sha256=census.SHA),windows=windows)))
    if '--register' in sys.argv:
        register = runpy.run_path(str(ITEMS/'RE-006-node115-orderbook-hyperliquidity-points/register.py'))['main']
        register.__globals__.update(PACKET=REL,PREFIX=PREFIX)
        register()


if __name__=='__main__':
    main()
