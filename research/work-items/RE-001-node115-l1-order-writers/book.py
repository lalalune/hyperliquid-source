"""Check a callback path and its other-market control using two RE-010 builds."""
import csv
from pathlib import Path
import struct
import sys

from orders import C, check, sha, own, compare

HERE = Path(__file__).resolve().parent
ROUTES = {'Perp': (0x1ee7330, 0x1ee79a8, 0x1e326f0, 0x2677580, 0x1f71600),
          'Spot': (0x1d7f620, 0x1d81c9b, 0x1e38090, 0x267d380, 0x1f18c40)}


def read(path):
    objects = list(path.glob('*.alt_trading_json_decode-*.rcgu.o.rcgu.o'))
    check(len(objects)==16, 'fresh build')
    selected = {}
    for obj in map(C.Obj,objects):
        for sym,b,rel,*_ in obj.funcs:
            if '4Book' not in sym or len(b) not in (655,593,12912):
                continue
            name, = C.demangle([sym])
            for market in ROUTES:
                if f'::{market}Market>' not in name or '::book::Book<' not in name:
                    continue
                check((market,len(b)) not in selected, 'duplicate symbol')
                selected[market,len(b)] = sym,b,[(i,k,add,s.name) for i,k,s,add in rel]
    check(len(selected)==6, 'book probes')
    return selected


def call(code, start, i):
    check(code[i-1]==0xe8, 'direct call')
    return start+i+4+struct.unpack_from('<i', code, i)[0]


def main():
    data = Path('artifacts/node/115/hl-node').read_bytes()
    check(sha(data)==own.SHA, 'node')
    with Path('work/index/node-115-fde.tsv').open() as stream:
        ends = {int(r['start_va'],16):int(r['end_va'],16) for r in csv.DictReader(stream, delimiter='\t')}
    def target(a):
        return data[a-4096:ends[a]-4096]
    a,b = [read(Path('work')/p/'release/deps') for p in sys.argv[1:]]
    print(own.SHA)
    for market, (parent,site,seq,visit,book) in ROUTES.items():
        check(call(target(parent),parent,site-parent+1)==seq, 'market branch')
        print(market,hex(parent),hex(site))
        other = 'Perp' if market=='Spot' else 'Spot'
        for start,n,off,dest,next_size in ((seq,655,195,visit,593),(visit,593,202,book,12912)):
            sym,body,rel = a[market,n]
            check((sym,body,rel)==b[market,n], 'repeat')
            check((off,4,-4,a[market,next_size][0]) in rel, 'object edge')
            check(a[other,next_size][0]!=a[market,next_size][0], 'market symbol')
            t = target(start)
            fields = dict(body=body.hex(), fields=rel)
            check(compare(t,fields)==[] and call(t,start,off)==dest,'binding')
            check(compare(t,dict(body=a[other,n][1].hex(),fields=a[other,n][2]))==[], 'other layout')
            for i in (0,off):
                bad = bytearray(t)
                bad[i] ^= 1
                if i:
                    check(compare(bad,fields)==[] and call(bad,start,off)!=dest, 'redirect')
                else:
                    check(compare(bad,fields)==[i], 'opcode')
            print(hex(start),hex(ends[start]),n,sum(x==y for x,y in zip(body,t)),n-4*len(rel),
                  hex(start+off-1),hex(dest),sha(t),sha(body))
            print('fields',[(i,k,add) for i,k,add,_ in rel])
        sym,body,rel = a[market,12912]
        check(b[market,12912][1]==body and len(target(book))==13342, 'reader lengths')
        name, = C.demangle([sym])
        check('::deserialize_struct::' in name and 'serde_json::' in name,'reader')
        print(hex(book),hex(ends[book]),len(target(book)),len(body),sha(target(book)),sha(body),name)


if __name__=='__main__':
    main()
