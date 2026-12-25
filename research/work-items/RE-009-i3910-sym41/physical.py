"""Separate native frame order, forced-order dissent, and conditional sorted reprojection."""
from outside import *
from trials import cases


def inspect_orders(s,cluster,samples):
    records=json.loads((HERE/'frames.json').read_bytes())
    sections=json.loads((HERE/'allocated.json').read_bytes())
    regular=[]
    for name,f in records.items():
        if not name.startswith('legacy'):
            continue
        rows=f['records']
        check(len(rows)==12 and f['stride32']and f['order']==list(range(12)),'ordinary FDE order')
        labels=samples[name[6:]or'default'][1]
        check([r[0]for r in rows]==sorted(a for item in labels.values()for a in item['pair']),'legacy placement')
        regular.append(name)
    check(len(regular)==11,'natural CFI cohort')
    # Construct an external anchor using only the aligned predecessor and
    # successor. Later compare the conditional projections with the observed
    # region. Never assign any symbol to a particular member of a U256 pair.
    methods=cluster['methods']
    p0=methods[0]['address']
    before=s.near(p0)[0]
    after=s.ordered[bisect_right(s.ordered,methods[-1]['address'])]
    start=before+((s.sizes[before]+15)&~15)
    a=s.starts[before]+s.frames[s.starts[before]][1]
    z=s.starts[after]
    def cie(fde):
        return fde+4-i32(s.get('.eh_frame',fde+4,4))
    common=cie(s.starts[before])
    check(common==cie(z)and z-a==32*22 and start==p0,'external bounds')
    hb=s.base['.eh_frame_hdr']
    header=s.parts['.eh_frame_hdr']
    j=header.find(pack('<ii',before-hb,s.starts[before]-hb))+8
    check(j>=20 and (j-12)%8==0 and header[j+22*8:j+23*8]==pack('<ii',after-hb,z-hb),'index anchors')
    summary={}
    for order,blocks in sections.items():
        f=records['rank'+order]
        check(f['order']!=list(range(22))and not f['stride32'],'forced physical dissent')
        changed={k:len(w['changes'])for k,w in blocks.items()if w['changes']}
        c=order.count('1')
        check(changed==({'.note.gnu.build-id':20,'.eh_frame':4*c,'.eh_frame_hdr':2*c,'.text':4*c}
                        if c else {}),'compiled section differences')
        area=bytearray()
        index=bytearray()
        pc=start
        for i,(m,r)in enumerate(zip(methods,f['records'],strict=True)):
            linked,n,h,b,base,blob,symbol=r
            obj=bytes.fromhex(blob)
            check(pc==m['address']and n==m['size']and len(obj)==32,'shape')
            check(i32(obj)==28 and b+4-i32(obj,4)==base and b+8+i32(obj,8)==linked and
                  i32(obj,12)==n,'source FDE')
            loc=a+i*32
            area+=obj[:4]+pack('<Ii',loc+4-common,pc-loc-8)+obj[12:]
            index+=pack('<ii',pc-hb,loc-hb)
            pc+=(n+15)&~15
        check(pc==after and area==s.get('.eh_frame',a,len(area)) and
              index==s.get('.eh_frame_hdr',hb+j,len(index)),'conditional sorted projection')
        summary[order]=dict(forced_raw_changes=changed,input_order=f['order'],
                            sorted_fde_sha256=sha(area),sorted_header_sha256=sha(index))
    check(len(set(r['sorted_fde_sha256']for r in summary.values()))==1,'projected CFI disagreement')
    return dict(ordinary=regular,before=before,after=after,cie=common,fde=[a,z-a],
                hdr=[hb+j,len(index)],alternatives=summary)
