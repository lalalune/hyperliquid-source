"""RE-001 #3929. Trace UntriggeredOrder through collector and variant specializations."""
from collections import Counter, defaultdict
import csv
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
BASE = Path('research/work-items/RE-001-node115-l1-tracker-drop')
sys.path.insert(0, str(BASE))
from inventory_drop import HELD, inv, own, check, sha
sys.path.insert(0, 'research/work-items/RE-008-alt-state-decoders')
import census as C
from build import probe

ROOTS = {228: 0x2d56200, 836: 0x2402ed0, 930: 0x2403220, 606: 0x2d387e0,
         1231: 0x2d38310, 225: 0x23fb1d0, 496: 0x23fafe0}
COUNTS = {228: 12, 836: 5, 930: 5, 606: 6, 1231: 6, 225: 4, 496: 6}
CORE_VEC = {0x25dca10, 0x449a870, 0x5195870}
CORE_STREAM = {0x25dd010, 0x449add0, 0x5195dd0}
CORES = CORE_VEC | CORE_STREAM
HIDDEN = {0x5a240f0, 0x5a247f0, 0x5a1fb40, 0x5a20100}
# (outer collector, newtype_variant, inner record, one-byte name)
VIA = [(0x527c5c0, 0x53050f0, 0x5a240f0, 's'), (0x527c5c0, 0x52fff00, 0x5a1fb40, 't'),
       (0x52b03f0, 0x5303300, 0x5a247f0, 's'), (0x52b03f0, 0x5300ed0, 0x5a20100, 't')]


def compiled(path):
    check((path/'l/src/lib.rs').read_text() == probe(), 'Rust input')
    objects = list(map(C.Obj, C.objects(path/'target/release/deps', 'order_writers')))
    functions = {f[0]: f for obj in objects for f in obj.funcs}
    symbols = [s for s in functions if 'rmp_serde' in s and 'PerpMarket' in s]
    result = {}
    for s, name in zip(symbols, C.demangle(symbols), strict=True):
        if not name.startswith('<order_writers::') or '::serialize::<&mut rmp_serde' not in name:
            continue
        if 'StructMapConfig' in name or 'UntriggeredOrder' in name:
            continue
        kind = 'trigger' if 'TriggerOrder<' in name else 'trail' if 'TrailingStopOrder<' in name else None
        if 'OrderCore<' in name:
            kind = 'core'
        if not kind:
            continue
        mode = 'stream' if 'FallibleWriter' in name else 'vec'
        ismap = '::L1Map<' in name
        key = f'{"map" if ismap else "row"}-{kind}-{mode}'
        check(key not in result, key)
        _, body, rel, *_ = functions[s]
        names = C.demangle([r[2].name for r in rel])
        fields = [[off, k, add, dest] for (off, k, sym, add), dest in zip(rel, names)]
        result[key] = dict(symbol=name, body=body.hex(), fields=fields)
        if ismap:
            [(off, k, symbol, add)] = rel
            check((len(body), off, k, add) == (228, 215, 4, -4) and
                  body[214:219] == bytes.fromhex('e800000000') and
                  'collect_seq' in names[0], key)
            collector = functions[symbol.name][1]
            result[key]['collector'] = [len(collector), sha(collector)]
    check(len(result) == 10, result.keys())
    return result


def compare(t, entry):
    body = bytes.fromhex(entry['body'])
    if len(body) != len(t):
        return 'extent'
    fields = set()
    for off, kind, add, _ in entry['fields']:
        check(0 <= off <= len(t)-4 and kind in C.PC + C.GOT and add == -4, 'field')
        fields.update(range(off, off+4))
    return [i for i in range(len(t)) if t[i] != body[i] and i not in fields]


def binding(t, a, dest):
    return len(t) == 228 and t[214] == 0xe8 and a+219+struct.unpack_from('<i', t, 215)[0] == dest


def cross_collectors(prior, reg, stops, edges, inc, loc, names, slots, ends, frontier):
    """Test the ownership stop rule without assigning its extra destinations."""
    roots = set(prior)
    seen = inv.walk(roots, edges, stops, 'BAPVT')
    check(set(seen)-stops == set(frontier), 'joint walk')
    reached = roots | set(frontier)
    deps = {a for a,(c,_,dep) in reg.items() if dep and c=='vendored-crates'
            and not slots[a] and inc[a] and all(k=='B' for _,k in inc[a])}
    layers = {}
    while True:
        layer = {a for a in deps-reached if all(p in reached for p,_ in inc[a])}
        if not layer:
            break
        for a in sorted(layer):
            depth,p = min((seen[b][0],b) for b,_ in inc[a])
            seen[a] = depth+1,p,'B'
            layers[a] = max(layers.get(b,0) for b,_ in inc[a])+1
        reached.update(layer)
    extra = defaultdict(set)
    for p in layers:
        for a,k in edges[p]:
            if k=='B' and a not in reached and a not in stops:
                extra[a].add(p)
    result = ['start\tend\tvendor_predecessors\troot_scope\twitness\tlocations\tdecoder']
    for a in sorted(extra):
        p = min(extra[a], key=lambda b:(seen[b][0],b))
        path = [f'B:{a:#x}']
        while p not in roots:
            depth,b,k = seen[p]
            check((p,k) in edges[b] and seen[b][0]+1==depth,'crossing predecessor')
            path.append(f'{k}:{p:#x}')
            p = b
        path.append(hex(p))
        result.append('\t'.join([hex(a),hex(ends[a]),inv.join(map(hex,extra[a])),
                     prior[p][0],','.join(reversed(path)),inv.join(f'{c}:{v:x}' for c,v in loc[a]),
                     inv.join(f'{v:x}:{text}' for v,text in names[a])]))
    check(set(extra).isdisjoint(stops | set(frontier)), 'repeated target')
    print('through vendor',len(layers),max(layers.values()),len(extra),
          sum(ends[a]-a for a in extra),sum(bool(names[a]) for a in extra))
    return '\n'.join(result)


def main():
    d = Path('work')/sys.argv[1]
    cases = compiled(d/'a')
    check(cases == compiled(d/'b'), 'independent builds')
    im, fdes, rows = own.graph(2)
    check(sha(im.data) == own.SHA, 'target')
    ends = dict(fdes)
    inv.BASE = 'c4898211e5a91753f8175161261137a5c96d13eb'
    reg, digest, _ = inv.catalogue(im, ends)
    print(own.SHA, inv.BASE, digest, len(ends))
    print('Rust', sha(probe().encode()))
    for key, item in sorted(cases.items()):
        print(key, len(bytes.fromhex(item['body'])), len(item['fields']), item.get('collector', ['-'])[0])
    edges, inc, loc, names, slots, _ = inv.graph(im, ends, rows)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True

    def body(a):
        off = im.offset(a)
        return im.data[off:off+ends[a]-a]

    def shape(a):
        data, complete = inv.classes.normalize(md, body(a), a)
        check(complete, hex(a))
        return sha(data)

    def branches(a):
        return {x for x,k in edges[a] if k == 'B'}

    def size(a):
        return ends[a]-a

    shapes = {n: shape(a) for n,a in ROOTS.items()}
    sets = defaultdict(set)
    for a in ends:
        n = size(a)
        if n in shapes and shape(a) == shapes[n]:
            sets[n].add(a)
    check({n:len(v) for n,v in sets.items()} == COUNTS, 'full FDE search')
    trigger = sets[836] | sets[930]
    trail = sets[606] | sets[1231]
    records = trigger | trail
    maps = sets[228]
    parents = sets[496] | sets[225]
    check(all(reg[x][0] == 'orderbook' for x in parents), 'variant writers')
    pending = {int(r['start'],16) for r in csv.DictReader((BASE/'unassigned.tsv').open(), delimiter='\t')
               if r['owner']=='orderbook'}
    check((records | maps)-pending == HIDDEN, 'beyond registered stops')
    check((records | maps).isdisjoint(reg), 'prior registration')
    evidence = {}
    witnesses = {}
    for p in sorted(parents):
        s, = branches(p) & trigger
        t, = branches(p) & trail
        check((size(p),size(s),size(t)) in [(496,930,1231),(225,836,606)], 'paired variants')
        evidence[p] = sorted([s,t])
        for x in (s,t):
            sites = [i.address for i in md.disasm(body(p),p)
                     if i.mnemonic in ('call','jmp') and i.op_str==hex(x)]
            check(len(sites)==1, (p,x,sites))
            witnesses[hex(sites[0])] = [hex(p),hex(x),sha(body(p))]
    reached = {x for pair in evidence.values() for x in pair}
    check(reached == records-HIDDEN, 'known parent set')
    for p,v,a,tag in VIA:
        check(reg[p][0] == reg[v][0] == 'vendored-crates' and size(p)==1700 and size(v)==308
              and inc[v]=={(p,'B')} and branches(v) & records == {a}, 'variant bridge')
        ins = list(md.disasm(body(p),p))
        i, = [i for i,x in enumerate(ins) if x.mnemonic=='call' and x.op_str==hex(v)]
        lea = ins[i-3]
        check(lea.mnemonic=='lea' and lea.op_str.startswith('r9, [rip ') and
              ins[i-1].mnemonic=='push' and ins[i-1].op_str=='1', 'variant ABI')
        key = lea.address + lea.size + lea.disp
        check(im.data[im.offset(key)] == ord(tag) and (tag=='s') == (a in trigger), 'variant key')
        check(any(i.mnemonic=='call' and i.op_str==hex(a) for i in md.disasm(body(v),v)), 'inner')
        witnesses[hex(ins[i].address)] = [hex(p),hex(v),hex(a),tag,sha(body(p)),sha(body(v))]
        print('bridge', hex(p), hex(ins[i].address), hex(key), tag, hex(v), hex(a))
        reached.add(a)
    check(reached == records, 'missing record')
    # Find the common record written by both variants in each region.
    check(CORES.isdisjoint(reg) and CORES-pending=={0x5195dd0}, 'core boundary')
    for a in sorted(CORES):
        callers = {p for p,k in inc[a] if k=='B'}
        check(callers & trigger and callers & trail, 'common core')
        expected = {930,1231} if a in CORE_VEC else {836,606}
        check({size(p) for p in callers & records} == expected, 'writer mode')
        code = list(md.disasm(body(a),a))
        if a in CORE_VEC:
            keys = [(i.address,i.operands[-1].imm) for i in code
                    if i.mnemonic == 'mov' and i.op_str.startswith('byte ptr [')
                    and i.operands[-1].type==capstone.x86.X86_OP_IMM and 65<=i.operands[-1].imm<=122]
            expected_keys = b'tSrcsl' if a==0x25dca10 else b'tSrsl'
        else:
            refs = [i.address+i.size+i.disp for i in code
                    if i.mnemonic=='lea' and i.op_str.startswith('rsi, [rip')]
            keys = [(v,im.data[im.offset(v)]) for v in refs]
            expected_keys = b'tSrsABl'
        check(bytes(v for _,v in keys)==expected_keys, (hex(a),keys))
        print('core', hex(a), size(a), expected_keys.decode(), *(hex(x) for x,_ in keys))
    for a in records:
        check(len(branches(a) & CORES)==1, 'unique core call')
    records |= CORES
    paths = {}
    for a in sorted(maps):
        (p,k), = inc[a]
        b, = branches(a)
        check(inc[b] == {(a,'B')} and reg[b][0]=='vendored-crates' and k=='B', 'collector')
        pair, = [x for x in branches(b) if size(x)==579]
        tree, = [x for x in branches(b) if size(x)==537]
        check(reg[pair][0]=='vendored-crates' and reg[tree][0]=='rust-alloc', 'tuple or tree')
        vec, = branches(pair) & sets[930]
        stream = branches(b) & sets[836]
        check((size(b),len(stream)) in [(847,0),(1451,1),(1647,1)], 'stream')
        paths[a] = (p,b,pair,tree,vec,*stream)
    check(len({r[1] for r in paths.values()})==12 and
          set(Counter(r[2] for r in paths.values()).values())=={2}
          and {x for r in paths.values() for x in r[4:]}==trigger, 'paired paths')
    report = ['owner\tstart\tend\tcomparison\tcandidate\tcallers\tcallees\tpath']
    tests = {}
    for a in sorted(records | maps):
        check(not slots[a] and not loc[a] and all(k=='B' for _,k in inc[a]), 'unexpected source')
        n = size(a)
        t = body(a)
        via = '-'
        if a in maps:
            p,b,pair,tree,*dest = paths[a]
            via = ','.join(map(hex, paths[a]))
            model = 'map-trigger-' + ('vec' if size(b)==847 else 'stream')
            entry = cases[model]
            check(compare(t,entry)==[] and binding(t,a,b), model)
            check(compare(t,cases[model.replace('trigger','trail')])==[118,128,138], 'stride control')
            check(compare(t[:-1], entry)=='extent', 'end')
            for i in (0,118,214,215,216,217,218,227):
                bad = bytearray(t)
                bad[i] ^= 1
                if 215 <= i <= 218:
                    check(compare(bad,entry)==[] and not binding(bad,a,b), 'wrong binding')
                else:
                    check(compare(bad,entry)==[i], 'wrong code')
            check(all(not binding(t,a,q[1]) for x,q in paths.items() if x!=a), 'swapped collector')
            status, owner = 'body-only', 'shared-map'
        else:
            model = ('row-trigger-' if a in trigger else 'row-trail-') + ('vec' if n in (930,1231) else 'stream')
            if a in CORES:
                model = 'row-core-' + ('vec' if a in CORE_VEC else 'stream')
            entry = cases[model]
            result = compare(t,entry)
            if n==1231:
                check(result==[133,134,224,225], 'named tests')
                status = 'different'
            else:
                check(result=='extent', 'unequal length')
                status = result
            owner = 'orderbook'
        raw = bytes.fromhex(entry['body'])
        tests[hex(a)] = dict(target=t.hex(), candidate=model, result=compare(t,entry),
                            raw_equal=sum(x==y for x,y in zip(t,raw)) if len(t)==len(raw) else None)
        report.append('\t'.join([owner,hex(a),hex(ends[a]),status,model,
                                ','.join(hex(x) for x,k in sorted(inc[a])),
                                ','.join(map(hex, sorted(branches(a)))),via]))
    print('map',len(maps),sum(size(a) for a in maps),sum(tests[hex(a)]['raw_equal'] for a in maps))
    print('records',len(records),sum(size(a) for a in records),'beyond stops',len(records-pending))
    totals = Counter()
    with (BASE/'members.tsv').open() as stream:
        prior = {int(x['start'],16):(x['owner'],x['comparison']) for x in csv.DictReader(stream,delimiter='\t')}
    with (BASE.parent/'RE-001-node115-l1-cancel-routes/delta.tsv').open() as stream:
        for x in csv.DictReader(stream,delimiter='\t'):
            prior[int(x['start'],16)] = x['owner'],x['comparison']
    check(len(prior)==8984 and not (prior.keys() & (records|maps)), 'baseline')
    # Keep the previous ownership hypotheses only where the catalogue is silent.
    updates = ['owner\tstart\tend\tcomparison\txref']
    for a,(owner,status,dep) in sorted(reg.items()):
        if owner in inv.LANE and prior.get(a)!=(owner,status):
            check(not dep, 'dependency owner')
            incoming = inv.join(f'{p:#x}:{k}' for p,k in inc[a])
            updates.append(f'{owner}\t{a:#x}\t{ends[a]:#x}\t{status}\t{incoming}')
            prior[a] = owner,status
        elif a in prior:
            check(prior[a]==(owner,status), 'reassignment')
    print('registry updates',len(updates)-1)
    for a in records:
        prior[a] = 'orderbook', 'different' if size(a)==1231 else 'extent'
    check(all(ends[a]<=b for a,b in zip(sorted(prior),sorted(prior)[1:])), 'overlap')
    for c in inv.LANE:
        counts = Counter(k for x,k in prior.values() if x==c)
        print(c, sum(counts.values()),sorted(counts.items()))
        totals.update(counts)
    print('union', sum(totals.values()), sorted(totals.items()))
    # A shared serializer does not grant ownership of its callbacks.
    stops = set(reg) | set(prior) | maps | HELD
    frontier = defaultdict(set)
    for c in inv.LANE:
        roots = {a for a,(owner,_) in prior.items() if owner==c}
        visits = [inv.walk(roots,edges,stops,m) for m in ('B','BAPV','BAPVT')]
        opened = [set(v)-stops for v in visits]
        check(opened[0]<=opened[1]<=opened[2], c)
        for a in opened[2]:
            frontier[a].add(c)
        print('reachable', c, *map(len,opened))
    print('unresolved',len(frontier),'shared',sum(len(v)>1 for v in frontier.values()))
    crossing = cross_collectors(prior, reg, stops, edges, inc, loc, names, slots, ends, frontier)
    obj = dict(target=own.SHA, candidates=cases, comparisons=tests, witnesses=witnesses)
    for name, content in [('crossings.tsv',crossing),('updates.tsv','\n'.join(updates)),('delta.tsv','\n'.join(report)),('comparison.json',json.dumps(obj,sort_keys=True))]:
        buf = (content+'\n').encode()
        if '--write' in sys.argv:
            (HERE/name).write_bytes(buf)
        check(buf==(HERE/name).read_bytes(), name)
        print(name,sha(buf))


if __name__ == '__main__':
    main()
