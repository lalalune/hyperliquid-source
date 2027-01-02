"""Compare both nested Error tables, their Display tables and actual FUNCs."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'diagnostic-construct'))
from check import Object, SHA256, compare, dest, load_image, require, sha


def extract(directory):
    hits = []
    for f in sorted(Path(directory).glob('checkpoint_scan-*rcgu.o')):
        data = f.read_bytes()
        if data.startswith(b'\x7fELF'):
            o = Object(data)
            hits.extend((o, sec) for sec,(name,_,_) in o.functions.items()
                        if 'anyhow5error' in name and '3msg17' in name)
    (o,msg), = hits

    def child(sec, field, kind, add):
        (name, target, start), = [r for n,k,a,r in o.edges(sec)
                                  if (n,k,a) == (field,kind,add)]
        require(start == 0 and target, name)
        return target

    ctor = child(msg, 66, 4, -4)
    root = child(ctor, 8, 2, -4)
    out = []
    for slot, field in [(8,7),(16,6)]:
        accessor = child(root, slot, 1, 0)
        table = child(accessor, field, 2, -4)
        display = child(table, 40, 1, 0)
        require(len(o.data[table]) == 88 and len(o.data[display]) == 32, 'layout')
        require([n for n,*_ in o.edges(table)] == [0,24,32,40,48,56,64,72,80]
                and [n for n,*_ in o.edges(display)] == [0,24], 'table fields')
        methods = {}
        for off in [0,24,32,48,56,64,72,80]:
            s = child(table, off, 1, 0)
            if off in (0,32):
                require(child(display, 0 if off == 0 else 24, 1, 0) == s, 'Display')
            if slot == 16 and off == 0:
                require(child(ctor, 149, 4, -4) == s, 'outer cleanup')
            name,b,rels = o.functions[s]
            refs = []
            for n,k,a,(symbol,sec,start) in o.edges(s):
                size = {56:16,64:40}.get(off,0)
                refs.append((n,k,a,symbol.split('17h')[0],
                             o.data[sec][start:start+size] if size else b''))
            require(rels == [r[:3] for r in refs], 'RELA')
            methods[off] = (name.split('17h')[0], b, refs)
        out.append((o.data[table], o.data[display], methods))
    return out


def main():
    im = load_image()
    rel = im.relative()
    print('RE-009 Linux x86-64 #115', SHA256, sys.version.split()[0])
    src = extract(sys.argv[1])
    require(src == extract(sys.argv[2]), 'build disagreement')

    def read(va, size):
        p = im.offset(va)
        return im.blob[p:p+size]

    def body(va):
        return read(va, im.exact_fde(va)[1]-va)

    got = {(0,0):(0x64df4a0,0x635de30), (0,24):(0x64df700,0x1689750),
           (0,32):(0x64df720,0x167fa70), (1,24):(0x64dfc18,0x14566a0)}
    records = []
    for root,ctor,tables in [(0x6444bb8,0x2a020b0,[0x6444548,0x6444980]),
                             (0x649e478,0x4ece2a0,[0x649ddd8,0x649e378])]:
        require(dest(body(ctor),ctor,8) == root, 'constructor')
        for i,(raw,sub,methods) in enumerate(src):
            accessor = rel[root+8+8*i]
            t = dest(body(accessor),accessor,6 if i else 7)
            u = rel[t+40]
            print('accessor',hex(accessor),body(accessor).hex(),hex(t),hex(u))
            require(t == tables[i] and u == t-32, 'table destination')
            for base,expected in [(t,raw),(u,sub)]:
                x = read(base,len(expected))
                print('layout',hex(base),expected.hex(),x.hex())
                require(x[8:24] == expected[8:24] and base+8 not in rel
                        and base+16 not in rel, 'size and alignment')
            require(rel[u] == rel[t] and rel[u+24] == rel[t+32], 'Display links')
            if i:
                require(rel[t] == dest(body(ctor),ctor,149), 'shared drop')
            for off,(name,b,refs) in methods.items():
                va = rel[t+off]
                x = body(va)
                print('method',off,hex(va),name,b.hex(),x.hex(),refs)
                fields = [dict(offset=n,kind=k,addend=a,width=4) for n,k,a,_,_ in refs]
                row = dict(start=va,end=va+len(x),target_sha256=sha(x),
                           source_sha256=sha(b),source_length=len(b),relocations=fields)
                records.append(row)
                if len(b) != len(x):
                    require(i and off == 0, 'unexpected extent')
                    print('extent mismatch',len(b),len(x))
                    continue
                row.update(compare(b,x,fields))
                require(row['relocation_qualified'], 'body')
                bad = bytes([x[0]^1])+x[1:]
                require(not compare(b,bad,fields)['relocation_qualified'], 'opcode')
                print('rejected opcode',hex(va))
                for n,k,a,symbol,data in refs:
                    to = dest(x,va,n)
                    require(a == -4, 'addend')
                    if data:
                        actual = read(to,len(data))
                        print('constant',hex(to),data.hex(),actual.hex())
                        require(k == 2, 'PC32')
                        row.update(data_equal=data == actual, data_va=to)
                        if off == 56:
                            address, value = [
                                (0x451f00, '5b476f77367870bec54e315b81707a15'),
                                (0x455710, '459f2f4ef3da11f25d322226abd1a06f')][i]
                            require(to == address and actual.hex() == value and
                                    len(data) == 16 and data != actual, 'type ID counterexample')
                        else:
                            require(off == 64 and len(data) == 40 and actual == data, 'description')
                    else:
                        slot,callee = got[i,off]
                        print('GOT',hex(to),hex(rel[to]))
                        require(k == 9 and to == slot and rel[to] == callee, 'GOT')
                    bad = bytearray(x)
                    bad[n] ^= 1
                    wrong = dest(bad,va,n)
                    require(compare(b,bad,fields)['relocation_qualified'] and
                            (read(wrong,len(data)) != actual if data else wrong != slot), 'redirect')
                    print('rejected redirect',hex(va+n))
    require(len({r['start'] for r in records}) == 32 and
            sum(r.get('raw_equal',False) for r in records) == 14 and
            sum(r.get('relocation_qualified',False) for r in records) == 30 and
            sum(r.get('data_equal') is False for r in records) == 4, 'totals')
    print('raw, qualified including raw, total',sum(r.get('raw_equal',False) for r in records),
          sum(r.get('relocation_qualified',False) for r in records),len(records))
    print(json.dumps(records,sort_keys=True))


if __name__ == '__main__':
    main()
