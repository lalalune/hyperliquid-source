"""Raw frame-order and relocation evidence for native versus controlled links."""
from capture import *
from struct import pack
from sweep import extract


def analyze(path):
    e=ELFFile(BytesIO(path.read_bytes()))
    frame=e.get_section_by_name('.eh_frame')
    hdr=e.get_section_by_name('.eh_frame_hdr')
    h=hdr.data()
    start=hdr['sh_addr']
    check(h[:4]==bytes.fromhex('011b033b'),'hdr type')
    index={start+unpack_from('<i',h,i)[0]:[start+i,start+unpack_from('<i',h,i+4)[0]]
           for i in range(12,len(h),8)}
    ret=[]
    obj=frame.data()
    for s in e.get_section_by_name('.symtab').iter_symbols():
        n=s['st_size']
        if n not in (105,116) or '9visit_seq' not in s.name:
            continue
        p=s['st_value']
        row,addr=index[p]
        off=addr-frame['sh_addr']
        size,cie,pc,length=unpack_from('<IIiI',obj,off)
        check(pc+addr+8==p and n==length,'matching FDE')
        ret.append([p,n,row,addr,addr+4-cie,obj[off:off+4+size].hex(),s.name])
    ret.sort()
    return ret


def main(base):
    out={}
    for tag in ('legacy',*[f'legacy{n}'for n in [*range(8),82,110]],'typed','retained',
                *['rank'+t for t in ('00','01','10','11')]):
        link=base/(tag+'.pie')
        rows=analyze(link)
        if tag.startswith('legacy'):
            data,_=extract(base/tag,link)
            check(len(rows)==12 and sorted(q for row in data for q in row[5:7])==[r[0]for r in rows],'12 links')
        if tag.startswith('rank'):
            rows=rows[:22]
        record=[r[3]for r in rows]
        order=[sorted(record).index(k)for k in record]
        contiguous=all(q-p==32 for p,q in zip(record,record[1:]))
        print(tag,len(rows),'stride32',contiguous,'FDE order',order)
        out[tag]=dict(order=order,stride32=contiguous,records=rows)
    blob=canon(out)
    if sys.argv[2:]==['--record']:
        (base/'frames.json').write_bytes(blob)
    else:
        check(not sys.argv[2:] and blob==Path(__file__).with_name('frames.json').read_bytes(),'fresh frames')
    print('PASS',sha(blob))


if __name__=='__main__':
    main(Path(sys.argv[1]))
