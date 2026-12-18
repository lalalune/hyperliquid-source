# MIT. Apply only actual ELF relocations to the independently compiled candidate.
import io, struct
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

def compare(o,obj,bindings,cases,expected):
    e=ELFFile(io.BytesIO(obj.read_bytes()))
    bases={'.text.cancel_native':o.START,'.rodata.cancel_native':0x7000000}
    data={name:bytearray(e.get_section_by_name(name).data()) for name in bases}
    slots={};records=[]
    bindings=dict(bindings)
    for rs in e.iter_sections():
        if not isinstance(rs,RelocationSection):continue
        section=e.get_section(rs['sh_info']).name
        if section not in bases:continue
        st=e.get_section(rs['sh_link'])
        for r in rs.iter_relocations():
            s=st.get_symbol(r['r_info_sym']);name=s.name
            if not name and isinstance(s['st_shndx'],int):name=e.get_section(s['st_shndx']).name
            typ=r['r_info_type'];off=r['r_offset'];add=r['r_addend']
            if 'panic_in_cleanup' in name:bindings[name]=o.image.relative[0x64df4c0]
            if name in bases:
                assert typ==2
                destination=bases[name]+s['st_value']
            elif typ==9:
                assert name in bindings,name
                if name not in slots:slots[name]=0x7100000+len(slots)*8
                destination=slots[name]
            else:
                assert typ==4 and name=='_Unwind_Resume',(typ,name)
                destination=bindings[name]
            value=destination+add-(bases[section]+off)
            struct.pack_into('<i',data[section],off,value)
            records.append({'section':section,'offset':off,'type':typ,'symbol':name,'addend':add,'destination':hex(destination)})
    lsda=e.get_section_by_name('.gcc_except_table.cancel_native').data()
    class Placed:
        relative={slot:bindings[name] for name,slot in slots.items()}
        def read(self,va,n):
            for name,base in bases.items():
                if base<=va and va+n<=base+len(data[name]):return bytes(data[name][va-base:va-base+n])
            raise AssertionError(('unmapped compiler read',hex(va),n))
    def uleb(pos):
        val=shift=0
        while True:
            b=lsda[pos];pos+=1;val|=(b&127)<<shift
            if b<128:return val,pos
            shift+=7;assert shift<64
    assert lsda[0]==255
    p=2
    if lsda[1]!=255:_,p=uleb(p)
    assert lsda[p]==1
    length,p=uleb(p+1);end=p+length;sites=[]
    while p<end:
        start,p=uleb(p);length,p=uleb(p);landing,p=uleb(p);action,p=uleb(p)
        sites.append((o.START+start,o.START+start+length,o.START+landing if landing else 0,action))
    assert p==end
    ops={x.address:x for x in o.cs.disasm(bytes(data['.text.cancel_native']),o.START)}
    assert sum(x.size for x in ops.values())==len(data['.text.cancel_native'])
    original_image,original_end=o.image,o.END
    original_coverage,original_edges=o.coverage,o.edges
    o.image=Placed();o.END=o.START+len(data['.text.cancel_native']);o.coverage=set();o.edges=set()
    try:
        for c,wanted in zip(cases,expected):
            got=o.interpret(c,ops,sites)
            assert got==wanted,(c,got,wanted)
        coverage={'instructions':len(o.coverage),'total':len(ops),'conditional_edges':len(o.edges)}
        assert coverage['instructions']==coverage['total']
        controls=[]
        for landing in sorted({r[2] for r in sites if r[2]}):
            changed=[(a,b,0 if lp==landing else lp,k) for a,b,lp,k in sites]
            witness=next((c for c,w in zip(cases,expected) if o.interpret(c,ops,changed)!=w),None)
            assert witness is not None,hex(landing)
            controls.append({'landing_offset':landing-o.START,'witness':witness})
    finally:
        o.image,o.END=original_image,original_end
        o.coverage,o.edges=original_coverage,original_edges
    return {'cases':len(cases),'coverage':coverage,'relocation_placement':records,'lsda_sites_relative':[[a-o.START,b-o.START,lp-o.START if lp else None,k] for a,b,lp,k in sites],'lsda_controls':controls,'placed_body_hex':bytes(data['.text.cancel_native']).hex(),'jump_table_hex':bytes(data['.rodata.cancel_native']).hex()}
