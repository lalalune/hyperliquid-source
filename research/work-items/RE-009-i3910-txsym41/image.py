"""Read only disjoint #115 functions, runtime slots and unwind records."""
from collections import defaultdict
from pathlib import Path
from struct import iter_unpack, pack, unpack_from

import capstone as cs
from fde_extents import parse_cie
from link import digest, edge
from unwind_compare_115 import blank_personality, parse_lsda, require, sections, strip_lsda, TARGET_NAMES

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
HIDE = {0x176d6c0:5588, 0x481548:20, 0x1080c34:84, 0xbae1c4:8, 0x19e608:292}
ONCE = 0x5c87d50


def single(values, why):
    s = set(values)
    require(len(s)==1,why)
    return next(iter(s))


def word(b, offset):
    return unpack_from('<i',b,offset)[0]


class Static:
    def __init__(self,root,fill):
        data = bytearray((root/'artifacts/node/115/hl-node').read_bytes())
        require(digest(data)==SHA,'#115 digest')
        self.secs = {q['name']:q for q in sections(data) if q['flags']&2 and q['type']!=8}
        for a,n in HIDE.items():
            k = self.offset(a,n)
            data[k:k+n] = bytes([fill])*n
        self.data = bytes(data)
        for a,n in HIDE.items():
            k = self.offset(a,n)
            require(self.data[k:k+n]==bytes([fill])*n,'redaction')
        base = unpack_from('<Q',data,32)[0]
        size,count = unpack_from('<HH',data,54)
        require(size==56,'ELF64 program header')
        self.lo,self.extent = single(((va,n) for kind,_,_,va,_,_,n,_ in
            iter_unpack('<IIQQQQQQ',data[base:base+count*size]) if kind==0x6474e552),'PT_GNU_RELRO')
        self.r = {}
        self.imports = {}
        self.slot = {}
        symbols = self.section('.dynsym')
        strings = self.section('.dynstr')
        for sec in ['.rela.dyn','.rela.plt']:
            first = self.secs[sec]['address']
            for i,(loc,m,add) in enumerate(iter_unpack('<QQq',self.section(sec))):
                kind = m&0xffffffff
                if kind==8:
                    require(m==8 and loc not in self.r,'relative uniqueness')
                    self.r[loc] = add
                    self.slot[loc] = first+24*i
                elif kind in (6,7):
                    start = unpack_from('<I',symbols,(m>>32)*24)[0]
                    self.imports[loc] = strings[start:strings.index(0,start)].decode()
        self.header = self.secs['.eh_frame_hdr']['address']
        hdr = self.section('.eh_frame_hdr')
        require(hdr[:4].hex()=='011b033b' and len(hdr)==12+8*word(hdr,8),'sorted index')
        self.fdes = {}
        for i,(k,j) in enumerate(iter_unpack('<ii',hdr[12:])):
            idx = self.header+12+8*i
            if idx in HIDE:
                continue
            a,f = self.header+k,self.header+j
            require(a not in HIDE and f not in HIDE and a not in self.fdes,'disjoint index')
            off = f-self.secs['.eh_frame']['address']+self.secs['.eh_frame']['offset']
            code,n = unpack_from('<iI',data,off+8)
            require(code+f+8==a and n>0 and (a+n<=0x176d6c0 or a>=0x176ec94),'FDE start and extent')
            self.fdes[a] = (n,f,idx)
        require(list(self.fdes)==sorted(self.fdes),'FDE order')
        self.md = cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
        self.md.detail = True

    def offset(self,a,n):
        s, = [q for q in self.secs.values() if q['address']<=a<=q['address']+q['size']-n]
        return a+s['offset']-s['address']

    def read(self,a,n):
        require(all(k+m<=a or a+n<=k for k,m in HIDE.items()),'withheld')
        off = self.offset(a,n)
        return self.data[off:off+n]

    def section(self,name):
        q = self.secs[name]
        return self.data[q['offset']:q['offset']+q['size']]

    def body(self,a):
        return self.read(a,self.fdes[a][0])

    def relro(self,a,n):
        require(self.lo<=a<=self.lo+self.extent-n,'RELRO bounds')
        return self.read(a,n)

    def frame(self,a,expect):
        n,f,k = self.fdes[a]
        raw = self.read(f,word(self.read(f,4),0)+4)
        c = f+4-word(raw,4)
        cie = self.read(c,word(self.read(c,4),0)+4)
        typ = parse_cie(cie,0,8,len(cie),c,0)
        stripped,_ = blank_personality(cie,typ['augmentation'])
        tail = strip_lsda(raw[16:],typ['lsda_encoding'])
        require(n==expect.get('range',len(bytes.fromhex(expect.get('raw','')))) and
                stripped.hex()==expect['cie'] and tail.hex()==expect['cfa'],'compiler unwind')
        require(self.read(k,8)==pack('<ii',a-self.header,f-self.header),'unwind index')
        result = dict(index=k,index_raw=self.read(k,8).hex(),fde=f,physical=raw.hex(),cie=c,
                      cie_raw=cie.hex(),cfa=tail.hex(),range=n)
        if typ['augmentation']=='zR':
            require(expect.get('lsda') is None and expect.get('personality') is None,'no cleanup')
        else:
            require(typ['augmentation']=='zPLR' and
                    TARGET_NAMES[self.r[typ['personality_slot']]]==expect['personality'],
                    'Rust unwind personality')
            addr = f+17+word(raw,17)
            lsda = self.read(addr,len(bytes.fromhex(expect['lsda'])))
            parsed = parse_lsda(lsda,0,len(lsda),lambda *_:None)
            sites = list(map(list,parsed['sites']))
            require(lsda.hex()==expect['lsda'] and sites==expect['sites'] and
                    parsed['types']==() and not parsed['filters'],'cleanup-only LSDA')
            result.update(lsda_va=addr,lsda=lsda.hex(),sites=sites,personality=expect['personality'])
        return result

    def match(self,a,expected):
        raw = self.body(a)
        holes = list(expected.get('fields',expected.get('refs',[])))
        cleared = bytearray(raw)
        found = {}
        ins = list(self.md.disasm(raw,a))
        require(sum(i.size for i in ins)==len(raw),'complete decoding')
        for i in ins:
            for op in i.operands:
                if op.type==cs.CS_OP_MEM and op.mem.base==cs.x86.X86_REG_RIP:
                    found[i.address-a+i.disp_offset] = i.address+i.size+op.mem.disp
                elif op.type==cs.CS_OP_IMM and i.mnemonic in ('call','jmp') and not a<=op.imm<a+len(raw):
                    found[i.address-a+i.imm_offset] = op.imm
        require(list(found)==[k for k,*_ in holes],'exact compiler fields')
        for k,kind,add,_ in holes:
            require(kind in (2,4,9) and add==-4 and edge(raw,a,k)==found[k],'reference decode')
            cleared[k:k+4] = bytes(4)
        require(cleared.hex()==expected['raw'],'complete compiler body')
        return dict(start=a,body_sha256=digest(raw),references=found,
                    unwind=self.frame(a,expected.get('frame',expected)))

    def location(self,addr,expected):
        raw = self.relro(addr,24)
        n,line,col = unpack_from('<QII',raw,8)
        path = self.read(self.r[addr],n).decode()
        require(raw.hex()==expected['raw'] and path==expected['path'] and
                (line,col)==(expected['line'],expected['column']),'compiler Location')
        return dict(address=addr,path=path,line=line,column=col,file=self.r[addr],relocation=self.slot[addr])


def normalized(raw,record):
    data = bytearray(raw)
    for k,*_ in record['refs']:
        data[k:k+4] = bytes(4)
    return data.hex()==record['raw']


def classify(t,probe):
    examples = {r['role']:r for r in probe['sections']}
    setter,callback = examples['setter'],examples['callback']
    sample = {q['role']:q for q in probe['observations'].values()}
    found = [a for a,(n,_,_) in t.fdes.items() if n==73 and normalized(t.body(a),setter)]
    cohorts = defaultdict(list)
    for a in found:
        body = t.body(a)
        addr = edge(body,a,48)
        if all(t.r.get(addr+k) in t.fdes and normalized(t.body(t.r[addr+k]),callback) for k in [24,32]):
            cohorts[edge(body,a,55)].append(a)
    require(len(found)==47 and sorted(map(len,cohorts.values()))==[5,5],'two setter families')
    result = []
    for loc,group in sorted(cohorts.items()):
        specs = [t.match(a,setter) for a in group]
        once = single([s['references'][64] for s in specs],'same Once slot')
        require(t.r[once]==ONCE and all(s['references'][55]==loc for s in specs),'same Once entry')
        vt = [s['references'][48] for s in specs]
        require(len(set(vt))==5,'distinct vtables')
        methods = single((tuple(t.r[q+j] for j in (24,32)) for q in vt),'common methods')
        for j,s in enumerate(specs):
            v = vt[j]
            require(t.relro(v,40).hex()==sample['setter']['table_raw'] and
                    [k for k in range(v,v+40) if k in t.r]==[v+24,v+32],'table layout')
            s.update(return_pc=group[j]+68,vtable=v,
                     relocations=[t.slot[v+24],t.slot[v+32]],callbacks=list(methods))
        cbs = [t.match(q,callback) for q in methods]
        for i,q in enumerate(methods):
            require(sorted(k for k,v in t.r.items() if v==q)==sorted(x+24+8*i for x in vt),
                    'five method users')
        require(cbs[0]['references']==cbs[1]['references'],'same failure destinations')
        e = cbs[0]['references']
        require(t.r[e[47]]==0x1680c10,'unwrap slot')
        result.append(dict(wrappers=specs,callbacks=cbs,
                    once=t.location(loc,sample['setter']['location']),
                    failure=t.location(e[41],sample['callback']['location']),
                    shape=''.join(str(sorted(vt).index(v)) for v in vt)))
    require(result[0]['callbacks'][1]['start']==0x176ce80,'wire40 disjoint callback anchor')
    return result


def runtime(t,sysroot):
    lib = {k:q for x in sysroot.values() for k,q in x['methods'].items()}
    records = {k:t.match(q,lib[k]) for k,q in [('once',ONCE),('unwrap',0x1680c10),
                                              ('panic',0x1680e60),('panic_fmt',0x1680e80)]}
    e = records['once']['references']
    require(len({e[k] for k in [45,278,424,528]})==1 and e[52]==e[435] and
            t.imports[e[45]]=='syscall' and t.imports[e[52]]=='__errno_location','futex imports')
    plt = t.read(e[536],6)
    require(plt[:2]==b'\xff\x25' and t.imports[edge(plt,e[536],2)]=='_Unwind_Resume','resume PLT')
    base = e[300]
    table = t.read(base,16)
    require(all(kind==2 and word(table,k)==ONCE+add-base-k for k,kind,add in
                lib['once']['switch']),'four-way switch')
    msg = t.read(e[474],42)
    require(msg==b'Once instance has previously been poisoned','ordinary poison message')
    c = records['unwrap']['references']
    detail = t.read(c[10],43)
    require(detail==b'called `Option::unwrap()` on a `None` value' and
            t.r[c[21]]==records['panic']['start'] and
            t.r[e[488]]==t.r[records['panic']['references'][14]]==records['panic_fmt']['start'],
            'shared panic formatting')
    entry = t.r[records['panic_fmt']['references'][40]]
    require(entry in t.fdes,'unwind entry')
    return dict(methods=records, ordinary=msg.decode(), unwrap=detail.decode(),begin_unwind=entry,
                switch=[base+word(table,k)-ONCE for k in range(0,16,4)])
