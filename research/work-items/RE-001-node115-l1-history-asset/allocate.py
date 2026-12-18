"""Reconcile the eight provisional allocations and follow the two new reader paths."""
from collections import Counter
import csv
import capstone
from visitors import CASES, ASSET, HISTORY, CONTROL, HERE, own, check, sha, save, json
import inventory as inv

REV = '9f757598e451611aa7126ef988a698cb2985461c'
OLD = '98d0f78a7f959328ee3a5d6ad99f937f9ea966dc'


def previous():
    for path in ['envelope/members.tsv', 'votes/delta.tsv', 'vault-lockup/delta.tsv',
                 'subaccount-writers/delta.tsv', 'vault-json/delta.tsv', 'user-state/delta.tsv',
                 'tracker-bytes/delta.tsv', 'vault-twin/delta.tsv']:
        with (HERE.parent/('RE-001-node115-l1-'+path)).open() as f:
            yield from csv.DictReader(f, delimiter='\t')


def run(im, fdes, graph):
    ends = dict(fdes)
    inv.BASE = OLD
    old = inv.catalogue(im, ends)[0]
    inv.BASE = REV
    reg, digest, skipped = inv.catalogue(im, ends)
    edges, inc, loc, names, slots, outside = inv.graph(im, ends, graph)
    print(own.SHA, REV, digest, 'FDEs', len(ends), 'excluded', len(skipped))
    prev = {}
    for r in previous():
        a = int(r['start'], 16)
        check(ends[a] == int(r['end'], 16), hex(a))
        prev[a] = (r['owner'], r['comparison'])
    prev = {a:v for a,v in prev.items() if v[0] in inv.LANE}
    check(len(prev) == 8556, 'previous')
    new = dict(prev)
    for a in prev.keys() & (old.keys()-reg.keys()):
        new[a] = prev[a][0], 'open'
    new.update({a:(c,k) for a,(c,k,_) in reg.items()})
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    check(CONTROL not in new and inc[CONTROL] == {(0x4973dc0,'B')} and
          names[CONTROL] == {(0x64979b8, 'struct UserState with 4 elements')}, 'negative')
    for a,(c,ty,n,caller) in CASES.items():
        doc = json.loads((HERE/c/'comparison.json').read_bytes())
        row, = doc['records']
        start = im.offset(a)
        check(doc['sha256'] == own.SHA and row['start'] == a and row['end'] == ends[a]
              and sha(im.data[start:start+ends[a]-a]) == row['target_body_sha256']
              and row['relocation_qualified'] and a not in new, hex(a))
        check(inc[a] == {(caller,'B')} and not slots[a] and
              names[caller] == names[a] and {t for _,t in names[a]} ==
              {f'struct {ty} with {n} elements'}, hex(caller))
        buf = im.data[im.offset(caller):im.offset(caller)+ends[caller]-caller]
        hits = [(hex(pc), buf[pc-caller:pc-caller+l].hex())
                for pc,l,m,x in md.disasm_lite(buf, caller) if m=='call' and x==hex(a)]
        check(len(hits)==1, hits)
        print('caller', hex(caller), hex(ends[caller]), hits, 'to', hex(a))
        new[a] = c,'reloc'
        if a == HISTORY:
            check(caller not in new, 'history caller')
            parent = json.loads((HERE/'parents.json').read_bytes())['callers'][c]
            check(parent['start'] == caller and bytes.fromhex(parent['target_hex']) == buf
                  and len(bytes.fromhex(parent['source_hex'])) != len(buf), 'extent')
            new[caller] = c,'extent'
        else:
            check(new[caller][0] == c, 'asset caller')
        fns = {int(x['function'],16) for x in row['destinations'].values() if 'function' in x}
        check(fns == {v for v,k in edges[a] if k in ('B','A')}, hex(a))
        for v,k in sorted(edges[a]):
            print(hex(a), k, hex(v), hex(ends[v]), new.get(v,('-','open')),
                  'same-build' if hex(v) in doc['helpers'] else '-')
        print('outside', sorted((hex(v),k) for v,k in outside[a]))
    roots = {a for a,(c,k) in new.items() if c in inv.LANE}
    stops = set(new) | {0x451b950,0x3d526f0,0x46dd7b0,0x44d6400,0x44d6680,0x2c00e90,
                        0x54ee070,0x54ee690,0x53cad70,0x53cb060}
    frontier = set()
    for c in inv.LANE:
        starts = {a for a in roots if new[a][0] == c}
        walks = [set(inv.walk(starts,edges,stops,m))-stops for m in ('B','BAPV','BAPVT')]
        check(walks[0] <= walks[1] <= walks[2], c)
        frontier.update(walks[2])
        print(c, len(starts), sorted(Counter(new[a][1] for a in starts).items()),
              'reachable', *map(len, walks))
    print('all', len(roots), sorted(Counter(new[a][1] for a in roots).items()), len(frontier))
    table = ['owner\tstart\tend\tcomparison\tbasis\txref\tdata_slots\tlocations\tdecoder']
    for a in sorted(roots):
        origin = ('packet' if a in CASES else 'typed caller' if a==CASES[HISTORY][-1] else
                  'catalogue' if a in reg else 'prior')
        links = sorted((new.get(b,('-',))[0]!=new[a][0], k[0]=='T', f'{d}{b:x}:{k}')
                       for d,g in [('from', inc), ('to', edges)] for b,k in g[a] if a!=b)
        table.append('\t'.join([new[a][0], hex(a), hex(ends[a]), new[a][1], origin,
            links[0][2] if links else '-', inv.join(map(hex, slots[a])),
            inv.join(f'{k}:{p:x}' for k,p in loc[a]), inv.join(f'{p:x}:{t}' for p,t in names[a])]))
    save('members.tsv', ('\n'.join(table)+'\n').encode())


if __name__ == '__main__':
    run(*own.graph(2))
