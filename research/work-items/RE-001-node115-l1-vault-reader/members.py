"""Check incoming references, endpoint ownership and the typed vaults denominator."""
import csv
from collections import Counter
from reader import HERE, START, CALLER, MAP, STREAM, UNIT, LENGTH, METHODS, GOT, CALLS, own, check, sha, json, save
import inventory as inv

REV = '938d549e9360ba10d4cebbb4a51ce7a258c5d941'


def run(im,ranges,rows):
    ends = dict(ranges)
    inv.BASE = REV
    reg,digest,_ = inv.catalogue(im,ends)
    edges,inc,loc,names,slots,outside = inv.graph(im,ends,rows)
    check(inc[START]=={(CALLER,'B')} and not slots[START] and not outside[START],'reader entry')
    check(inc[CALLER]=={(0x498ca00,'B')} and inc[UNIT]=={(START,'B')},'upstream')
    check(all((a,'B') in edges[CALLER] for a in [MAP,STREAM,START]),'sibling calls')
    expected = {(a,'B') for a in [LENGTH,UNIT,0x4892290,0x1681da0]}
    expected |= {(a,'A') for a in [0x57a6f70,0x5c4f380]}
    expected |= {(m,f'V{v:x}+18') for v,(m,_) in METHODS.items() if v!=0x64af240}
    check(edges[START]==expected,edges[START])
    rebuilt = json.loads((HERE/'comparison.json').read_bytes())
    check(rebuilt['sha256']==own.SHA and START not in reg,'snapshot')
    for r in rebuilt['records']+rebuilt['related']:
        a = r['start']
        check(r['relocation_qualified'] and ends[a]==r['end'] and
              r['target_body_sha256']==sha(im.data[im.offset(a):im.offset(a)+ends[a]-a]),hex(a))
    reg[START] = ('vaults','reloc',False)
    with (HERE.parent/'RE-001-node115-l1-votes/vaults.tsv').open() as stream:
        prior = [r for r in csv.DictReader(stream,delimiter='\t') if r['proposed']=='yes']
    owned = {int(r['start'],16) for r in prior}
    check(len(prior)==len(owned)==200,'typed vaults')
    changes = []
    for row in prior:
        a = int(row['start'],16)
        check(int(row['end'],16)==ends[a],'extent')
        status = reg[a][1] if a in reg else 'open'
        if row['comparison']!=status:
            changes.append((hex(a),row['comparison'],status))
    counts = Counter(reg[a][1] if a in reg else 'open' for a in owned)
    print(own.SHA,REV,digest)
    print('typed vaults',len(owned),sorted(counts.items()),changes)
    tables = {m:v for v,(m,t) in METHODS.items() if t}
    users = {a for m in tables for a,k in inc[m] if k==f'V{tables[m]:x}+18'}
    check(len(users)==28 and users&owned=={START,STREAM},'formatter users')
    check(all(reg[a][0]=='vendored-crates' for a in users-owned),'shared methods')
    addresses = users|set(tables)|{a for a,_ in expected}|{0x498ca00,CALLER,MAP,0x57a7010,0x1689420}
    lines = ['start\tend\ttyped_vaults\tallocation\tstatus\tcallers\tdata_slots\tformatter_edges']
    for a in sorted(addresses):
        c,status,_ = reg.get(a,('-','open',False))
        back = sorted(inc[a])
        callers = inv.join(f'{x:x}:{k}' for x,k in back) if len(back)<=30 else f'count={len(back)}'
        fmt = inv.join(f'{x:x}:{k}' for x,k in sorted(edges[a]) if x in tables)
        lines.append('\t'.join([hex(a),hex(ends[a]),str(int(a in owned)),c,status,
                               callers,inv.join(map(hex,sorted(slots[a]))),fmt]))
    print('formatter users',len(users),'shared',len(users-owned),'reader edges',len(expected))
    save('boundary.tsv',('\n'.join(lines)+'\n').encode())


if __name__=='__main__':
    run(*own.graph(2))
