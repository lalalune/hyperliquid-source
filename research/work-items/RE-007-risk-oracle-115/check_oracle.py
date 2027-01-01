"""Check the oracle input path and independently built Rust against #115."""
import io
import json
from pathlib import Path
import re
import runpy
import struct
import sys

import capstone
import elftools
from elftools.elf.elffile import ELFFile

OLD=runpy.run_path('research/work-items/RE-007-risk-oracle-clamp/verify.py')
elf,uw,need,decode,read_build,frame=(OLD[k] for k in
    ('elf','uw','need','decode','read_build','frame'))
HERE=Path(__file__).resolve().parent
CLAMP,PRODUCER,WIDTH=0x38ba5d0,0x23795c0,0x447fac0
KNOWN={
    'clamp':(CLAMP,2964,2982,599,609),
    'producer':(PRODUCER,1451,1435,318,319),
    'margin':(WIDTH,974,974,224,224),
}
GOT={**OLD['SLOTS'],0x64e6dc0:0x3c43150,0x64e5088:WIDTH,
     0x64df480:0x6355830,0x64df870:0x1681dc0,0x64df520:0x1681da0,
     0x64df620:0x1680cbf,0x64df498:0x141e264,
     0x64443f0:0x448f4e,0x642d1f8:0x448ed3}
META=b'l1/src/perp_meta.rs'
ORACLE=b'l1/src/clearinghouse/oracle/oracle.rs'
LOC={0x64768a8:(META,163,38),0x6478258:(META,287,28),0x646e410:(ORACLE,272,55),
     0x642d1f8:(ORACLE,433,18),0x64443f0:(b'l1/src/asset/pdi.rs',32,14)}
TEMPLATE=(b"\x19Mark price clamped asset=\xc0\x0c mark_price=\xc0\x14 clamped_mark_price=\xc0"
          b"\x15 external_perp_price=\xc0\x10 max_mark_price=\xc0\x00")
DATA={0x43f2dc:len(TEMPLATE),0x7bb520:56,0x451210:16,0x450170:16,
      **{va:8 for va in [0x459490,0x4592d8,0x4592b0,0x459788,0x459090,
                         0x459360,0x458d58,0x458d50,0x459010]}}
ROLE={
    0x3905a40:'dying_next',0x45547e0:'binary_search_by',0x4551d60:'binary_search_by',
    0x3cc68e0:'lookup',0x3ce7650:'remove',0x3cc83c0:'entry',0x3f15c10:'or_default',
    0x64e1890:'round',0x64e0fc0:'elapsed',0x64e4ea8:'alert',0x64df6e8:'format_inner',
    0x64df830:'unwrap_failed',0x64df848:'panic_const_sub_overflow',
    0x64df4a0:'_rjem_sdallocx',0x64df4c0:'panic_in_cleanup',0x64e0c10:'grow_one',
    0x64e8090:'impmNtB9_7Display3fmt',0x64e5a68:'floatdNtB7_7Display3fmt',
    0x39158e0:'Debug$GT$3fmt',0x38ede80:'drop_in_place',0x63f0a50:'_Unwind_Resume',
    0x1d65920:'search_tree',0x35bd660:'search_tree',0x64e5088:'margin',
    0x64df480:'_rjem_malloc',0x231e050:'do_reserve_and_handle',0x64df870:'panic_const_mul_overflow',
    0x64df520:'panic_const_add_overflow',0x64df620:'panic_bounds_check',
    0x64df498:'handle_error',0x64e6dc0:'resolve',
}
COLLECT=[0x1d65920,0x64e5088,0x35bd660,0x45547e0]
DST={
    'clamp':[r[2] for r in OLD['REFS']],
    'producer':COLLECT+[0x64df480]+COLLECT+[0x231e050]+[0x64443f0,0x64df870,0x64443f0,0x64df520]*2+
               [0x642d1f8,0x64df620,0x64df498,0x642d1f8,0x64df620,0x64df4a0,0x63f0a50],
    'margin':[0x459490,0x4551d60,0x64e6dc0,0x4592d8,0x4551d60,0x459490,
              0x4592b0,0x64768a8,0x64df830],
}
# Semantic referents in compiler order. This is never used to place a
# different-sized body or to shift instructions and count an aligned match.
ORDER={
    'clamp':[16,17,0,1,2,4,5,3,6,7,8,9,10,11,12,13,14,15,19,20,21,18,*range(22,49)],
    'producer':list(range(25)),
    'margin':list(range(9)),
}

def image_data(t,va,n):
    return elf.rodata(t,va,n)

def address(ins,base=0):
    if 'rip' in ins.op_str:
        return base+ins.address+ins.size+ins.disp
    return base+ins.operands[0].imm

def verify_calls(t,slots):
    read=lambda a,n:image_data(t,a,n)
    for va,dst in GOT.items():
        need(slots.get(va)==dst,'relative '+hex(va))
        print('RELATIVE',hex(va),hex(dst))
    for addr,(path,line,col) in LOC.items():
        need(read(addr+8,16)==struct.pack('<QII',len(path),line,col) and
             read(slots[addr],len(path))==path,hex(addr))
        print('Location',hex(addr),path.decode(),line,col)
    need(read(0x43f2dc,len(TEMPLATE))==TEMPLATE,'message template')
    need(read(0x7bb520,56)==struct.pack('<7d',*(10.**i for i in range(7))),'decimal scale')
    for va,values in [(0x451c00,(1.,1.5)),(0x459490,(.5,)),(0x4592d8,(.2,)),
                      (0x4592b0,(1.,)),(0x459788,(.9,)),(0x458d50,(1e9,))]:
        need(read(va,8*len(values))==struct.pack('<'+'d'*len(values),*values),'literal')
    edges={
        0x274f9d0:(0x274fb92,{
            0x274f9f5:'cmp bpl, 2',0x274fa2a:0x451c00,0x274fa3e:'cmp rax, qword ptr [r12 + 0x378]',
            0x274fa46:'jno 0x274fa90',0x274fa4d:'lea rcx, [r12 + 0x4c8]',
            0x274fa68:'mov qword ptr [rsp + 0x28], rcx',0x274fa77:'mov qword ptr [rsp + 0x38], rax',
            0x274fa7c:'lea rdi, [rsp + 0x90]',0x274fa89:0x2cfc8c0,
            0x274fb15:'mov rcx, qword ptr [rsp + 0x90]',0x274fb2d:'mov qword ptr [rsp + 0x28], rcx',
            0x274fb37:'movups xmmword ptr [rsp + 0x38], xmm0',0x274fb4a:'lea rsi, [rsp + 0x10]',
            0x274fb4f:0x2d193f0}),
        0x2cfc8c0:(0x2cfcace,{0x2cfc8d3:'movups xmm2, xmmword ptr [rsi + 0x20]',
                      0x2cfc8eb:'lea rsi, [rsp + 0x10]',0x2cfc8f0:PRODUCER}),
        0x2d193f0:(0x2d1a310,{0x2d1943a:'movupd xmm0, xmmword ptr [rsi + 0x18]',
            0x2d1943f:'movupd xmm1, xmmword ptr [rsi + 0x28]',
            0x2d19444:'movapd xmmword ptr [rsp + 0x250], xmm1',
            0x2d1944d:'movapd xmmword ptr [rsp + 0x240], xmm0',
            0x2d1a0df:'lea r8, [rsp + 0x240]',0x2d1a109:0x64e80a0}),
        0x5180e40:(0x5181d9f,{0x5181b98:0x64e80a0}),
    }
    for va,(end,checks) in edges.items():
        need(t.fde_extent(va)==end-va,'caller '+hex(va))
        body=t.read(va,end-va)
        ins={i.address:i for i in OLD['base']['MD'].disasm(body,va)}
        print('caller',hex(va),hex(end),elf.sha(body))
        for pc,check in checks.items():
            op=ins[pc]
            actual=address(op) if isinstance(check,int) else op.mnemonic+' '+op.op_str
            need(check==actual,hex(pc))
            print(' ',hex(pc),op.bytes.hex(),op.mnemonic,op.op_str)

class Objects:
    def __init__(self,d,crate):
        self.funcs=read_build(d/crate,crate)
        self.elf={p:ELFFile(io.BytesIO(p.read_bytes())) for p in sorted((d/crate).glob(
            f'{crate}.{crate}.*.rcgu.o'))}
        self.key=crate
        if crate=='producer':
            self.key,=[k for k,(_,r,_) in self.funcs.items() if
                       sum(z['symbol']=='margin' for z in r)==2]
            need('spec_from_iter..SpecFromIter' in self.key,'producer symbol')
        self.body,self.fields,self.path=self.funcs[self.key]

    def raw(self,name):
        # Some compiler data symbols are local section names, others are
        # defined in a different codegen unit and referenced by name.
        for p in [self.path]+[p for p in self.elf if p!=self.path]:
            obj=self.elf[p]
            tab=obj.get_section_by_name('.symtab')
            for sym in tab.get_symbol_by_name(name) or []:
                if isinstance(sym['st_shndx'],int):
                    return obj,sym['st_shndx'],sym['st_value']
            idx=obj.get_section_index(name)
            if idx is not None:
                return obj,idx,0
        raise ValueError('referent '+name)

    def data(self,name,n):
        obj,idx,off=self.raw(name)
        return obj.get_section(idx).data()[off:off+n]

    def location(self,name):
        obj,idx,off=self.raw(name)
        ptr,n,line,col=struct.unpack_from('<QQII',obj.get_section(idx).data(),off)
        need(ptr==0 and 0<n<256,'location layout')
        rel,=[s for s in obj.iter_sections() if s['sh_type']=='SHT_RELA' and s['sh_info']==idx]
        row,=[x for x in rel.iter_relocations() if x['r_offset']==off]
        need(row['r_info_type']==1,'location path relocation')
        sym=obj.get_section(rel['sh_link']).get_symbol(row['r_info_sym'])
        start=sym['st_value']+row['r_addend']
        text=obj.get_section(sym['st_shndx']).data()[start:start+n]
        return text,line,col

def check_field(unit,op,r,dst,t):
    off=op.address+(op.disp_offset if 'rip' in op.op_str else op.imm_offset)
    need(r['offset']==off and r['width']==4 and r['addend']==-4 and
         unit.body[off:off+4]==bytes(4),'RELA field')
    name=r['symbol']
    kind=r['kind']
    if dst in LOC:
        need(kind==2 and unit.location(name)==LOC[dst],'source Location '+hex(dst))
        return 'location'
    if dst in DATA:
        n=DATA[dst]
        need(kind==2 and unit.data(name,n)==image_data(t,dst,n),'source data '+hex(dst))
        return 'data'
    role=ROLE[dst]
    if dst in GOT:
        want=9
    elif dst==0x39158e0:
        want=2
    else:
        want=4
    need(kind==want and role in name,'role '+role+' '+name)
    return role

def helper(unit,again,sym,addr,t):
    data,rel,_=unit.funcs[sym]
    need((data,rel)==again.funcs[sym][:2],'repeated helper')
    raw=t.read(addr,t.fde_extent(addr))
    row=dict(start=addr,symbol=sym,source_bytes=len(data),target_bytes=len(raw),
             object_sha256=elf.sha(data),target_sha256=elf.sha(raw),relocations=rel)
    if len(data)==len(raw):
        stats=elf.bp.compare(data,raw,elf.strip(rel))
        outside=stats['non_relocation_difference_offsets']
        need((not outside)==(addr!=0x3905a40),'helper text '+hex(addr))
        row.update(raw_equal_bytes=stats['raw_equal_bytes'],outside=len(outside))
        if not outside:
            row['relocations']=elf.resolve([dict(r) for r in rel],raw,addr)
        print('helper',hex(addr),len(raw),'raw',stats['raw_equal_bytes'],
              'fields',len(rel),'outside',len(outside))
    else:
        need(addr==0x3f15c10 and (len(data),len(raw))==(410,416),'helper extent '+hex(addr))
        print('helper extent mismatch',hex(addr),len(data),len(raw))
    print('helper object',data.hex())
    print('helper target',raw.hex())
    return row

def serialize(x):
    if isinstance(x,bytes):
        return x.hex()
    raise TypeError(type(x))

def place_width_frame(unit,node):
    # Inspect the source FDE and the relocation that selects the compiled
    # function. Here there is no LSDA and the CIE has no personality.
    va,cie=0xebc630,0xca6ed8
    need(node.fdes[WIDTH]==dict(start=WIDTH,end=WIDTH+974,fde=va,cie=cie,
                                lsda=None),'width FDE metadata')
    obj=uw.Object(unit.path.read_bytes())
    (_,sec,off,size),=[f for f in obj.functions() if unit.key in f[0]]
    need(size==974 and off==0 and obj.section(sec)==unit.body,'width STT_FUNC')
    need(not uw.differences(obj.frame(sec,off),node.frame(WIDTH)),'width CFI')
    idx,lo,hi,(source_cie,info),back=obj._sites[sec,off]
    raw=obj.section(idx)[lo:hi]
    need(source_cie==node._record_bytes(cie) and info['augmentation']=='zR','width CIE')
    need(len(raw)==60 and struct.unpack_from('<IIII',raw)==(56,lo+4-back,0,974),
         'width frame range')
    rel=obj.relocations(idx)
    need([p-lo for p in rel if lo<=p<hi]==[8] and obj.place(rel[lo+8])==(sec,off),
         'width frame PC32')
    data=bytearray(raw)
    struct.pack_into('<Ii',data,4,va+4-cie,WIDTH-(va+8))
    need(data==node._record_bytes(va),'width frame placement')
    return raw,bytes(data)

def placement(unit,addresses):
    data=bytearray(unit.body)
    for row,dest in zip(unit.fields,addresses,strict=True):
        pos=row['offset']
        need(row['width']==4 and row['kind'] in (2,4,9) and row['addend']==-4
             and data[pos:pos+4]==bytes(4),'width RELA')
        struct.pack_into('<i',data,pos,dest-WIDTH-pos-4)
    return bytes(data)

def width_evidence(a,b,node,target,sites,sb,tb,differences):
    need(sb==tb and not differences and not uw.differences(frame(a.path,a.key),node.frame(WIDTH)),
         'width control flow or unwind')
    addresses=DST['margin']
    need(all(s['pc']==s['target_pc'] for s in sites),'width paired instructions')
    need(placement(a,addresses)==placement(b,addresses)==target,'width placement')
    summary=elf.bp.compare(a.body,target,elf.strip(a.fields))
    need(summary['raw_equal_bytes']==940 and summary['equal_non_relocation_bytes']==938
         and summary['relocation_qualified'],'width text')
    mask={j for r in a.fields for j in range(r['offset'],r['offset']+4)}
    need(len(mask)==36,'width mask')
    for j in range(len(target)):
        bad=bytearray(target)
        bad[j]^=1
        result=elf.bp.compare(a.body,bytes(bad),elf.strip(a.fields))
        need(result['relocation_qualified']==(j in mask)
             and placement(a,addresses)!=bad,'width field coverage')
    for j in range(9):
        changed=list(addresses)
        changed[j]+=1
        need(placement(a,changed)!=target,'width changed referent')
    unplaced,placed=place_width_frame(a,node)
    need((unplaced,placed)==place_width_frame(b,node),'repeat width FDE')
    for j in (0,4,8,12,16,59):
        bad=bytearray(placed)
        bad[j]^=1
        need(not elf.bp.compare_data(bytes(bad),node._record_bytes(0xebc630),[],{},
                                     0xebc630)['raw_equal'],'width frame control')
    print('width raw 940, outside 938/938, placed',len(target),
          'rejected',len(target),'one-byte changes and 9 referent shifts')
    print('width .eh_frame',hex(0xebc630),'object',unplaced.hex(),
          'placed',placed.hex(),'rejected 6 changes')
    evidence=dict(status='relocation-qualified',relocations=elf.resolve(
        [dict(r) for r in a.fields],target,WIDTH),
        placed_body_sha256=elf.sha(placement(a,addresses)),
        fde=dict(address=0xebc630,size=60,section='.eh_frame',cie=0xca6ed8,
                 raw=unplaced.hex(),body_sha256=elf.sha(placed)),**summary)
    return evidence,placed

def compare(root,crate,t,node):
    va,size,built,n,m=KNOWN[crate]
    a,b=[Objects(root/sub,crate) for sub in ('a','b')]
    body,fields=a.body,a.fields
    need((a.key,body,fields)==(b.key,b.body,b.fields),'two builds')
    need(t.fde_extent(va)==size and len(body)==built,crate+' extent')
    target=t.read(va,size)
    ti,tb=OLD['route'](target) if crate=='clamp' else decode(target)
    si,sb=decode(body)
    need((len(ti),len(si))==(n,m),'instruction count')
    refs=lambda ins:[op for op in ins if op.mnemonic=='call' or 'rip' in op.op_str]
    tr=refs(ti)
    need([address(op,va) for op in tr]==DST[crate],'target references')
    print(crate,hex(va),hex(va+size),a.key)
    print('target',size,n,'instructions',len(tb),'branches',len(tr),'references',elf.sha(target))
    print(target.hex())
    print('source',built,m,'instructions',len(sb),'branches',len(fields),'RELA',elf.sha(body))
    print(body.hex())
    roles=[]
    children=[]
    for op,r,idx in zip(refs(si),fields,ORDER[crate],strict=True):
        dest=DST[crate][idx]
        label=check_field(a,op,r,dest,t)
        need(label==check_field(b,op,r,dest,t),'repeat referent')
        sym=r['symbol'].removeprefix('.text.')
        print('role',hex(op.address),hex(r['offset']),r['kind'],label,
              'target',hex(tr[idx].address),hex(dest))
        roles.append(dict(**r,pc=op.address,label=label,target_pc=tr[idx].address,referent=dest))
        if sym in a.funcs and not any(c['symbol']==sym for c in children):
            children.append(helper(a,b,sym,dest,t))
    f=frame(a.path,a.key)
    g=node.frame(va)
    need(f==frame(b.path,b.key) and f['range']==built and g['range']==size,'unwind')
    differences=[k for k in ('range','cie','cfa','personality','lsda','sites') if f[k]!=g[k]]
    extras={}
    if crate=='margin':
        evidence,extras['margin-fde.bin']=width_evidence(a,b,node,target,roles,sb,tb,differences)
        extras['margin-placed.bin']=placement(a,DST['margin'])
    else:
        print('unwind unequal',differences,'extent mismatch; no primary mask or alignment score')
        evidence=dict(status='extent-mismatch')
    return dict(start=va,end=va+size,symbol=a.key,source_offset=0,source_length=built,
        target_body_sha256=elf.sha(target),source_body_sha256=elf.sha(body),
        source_relocations=roles,source_branches=sb,target_branches=tb,
        object_frame=f,target_frame=g,helpers=children,**evidence),body,extras

def portable(blob):
    # ThinLTO appends the importing module's numeric discriminator to
    # promoted symbols. Preserve the full mangling, constant name and
    # ordinal. A bijective renaming must also preserve all equalities.
    tags={}
    def name(m):
        key=m[2]
        need(int(key)<2**64,'ThinLTO discriminator')
        return m[1]+str(tags.setdefault(key,len(tags))).encode()
    return re.sub(rb'("symbol": "[^"\n]+\.llvm\.)(0|[1-9][0-9]{0,19})(?=")',name,blob)

def verify_records(fresh,saved):
    new=portable(fresh)
    need(new==portable(saved),'records.json')
    name=next(re.finditer(rb'"symbol": "[^"\n]+\.llvm\.(\d+)"',fresh))
    drift=fresh[:name.start(1)]+b'11223344'+fresh[name.end(1):]
    changed=fresh.replace(b'dying_next',b'other_next')
    bad_field=fresh.replace(b'"width": 4',b'"width": 8',1)
    need(new!=portable(drift) and new!=portable(changed) and new!=portable(bad_field),
         'symbol identity or field validation')
    print('two fresh builds compared exactly, saved ThinLTO labels identical:',fresh==saved)
    print('rejected module split, helper rename and field width change')

def main(root,write):
    t,node=elf.Target(),uw.load_target()
    sec=t.secs['.rela.dyn']
    slots={va:dst for va,k,dst in struct.iter_unpack('<QQq',image_data(t,sec['addr'],sec['size'])) if k==8}
    print('RE-007 #3916 Linux x86-64 node #115',elf.TARGET_SHA256)
    print('Python',sys.version.split()[0],'capstone',capstone.__version__,'pyelftools',elftools.__version__)
    verify_calls(t,slots)
    records=dict(target_sha256=elf.TARGET_SHA256,windows=[])
    outputs={}
    previous=Objects(root/'before','margin')
    need(previous.body==(HERE/'before/margin.bin').read_bytes()
         and len(previous.body)==978 and len(previous.fields)==10
         and len(previous.body)!=t.fde_extent(WIDTH),'prior width extent')
    print('rejected original width candidate',len(previous.body),len(previous.fields),
          'RELA',elf.sha(previous.body))
    print(previous.body.hex())
    for crate in KNOWN:
        row,outputs[crate+'.bin'],extras=compare(root,crate,t,node)
        outputs.update(extras)
        records['windows'].append(row)
    outputs['records.json']=(json.dumps(records,indent=2,default=serialize, sort_keys=True)+'\n').encode()
    for name,blob in outputs.items():
        path=HERE/name
        if write:
            path.write_bytes(blob)
        if name=='records.json':
            verify_records(blob,path.read_bytes())
        else:
            need(path.read_bytes()==blob,name)
        print(name,elf.sha(blob))

if __name__=='__main__':
    main(Path(sys.argv[1]),sys.argv[2:]==['--write'])
