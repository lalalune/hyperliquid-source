"""Predict from blinded compiler inputs and disjoint evidence only."""
from collections import Counter,defaultdict
from pathlib import Path
from struct import pack_into
import sys
from redact import (Outside,check,one,sha,canon,inputs,i32,operands,pack,unpack_from,re,json,
                    HERE,NODE,ROOTS,INFO,DEC,CONS,TID,ERR,SER,HASH,ABCI,PEER,STAGE,LTH,CLONE,DROP)

W=Path('research/work-items')
HINTS='c8284934707d03bb6b6f82d6ae16c43bf5702bd714c6c3a27ddf77d3a4f3d9e7'
PUBLIC=Path('src/node115-risk-spot-keyed-refresh/vendor/rayon-1.10.0/src')


def masked(raw,offsets):
    b=bytearray(raw)
    for k in offsets:
        b[k:k+4]=bytes(4)
    return bytes(b)


def closest(items,key,label):
    dist=min(map(key,items))
    return one((q for q in items if key(q)==dist),label)


class Plan(Outside):
    def __init__(self,fill):
        super().__init__(fill,inputs())
        self.plans={}
        self.graph={}
        self.witness={}
        self.alts=defaultdict(lambda:defaultdict(set))
        self.slots=defaultdict(list)
        for a,q in self.dyn.items():
            self.slots[q].append(a)
        hints=(HERE/'hints.json').read_bytes()
        check(sha(hints)==HINTS,'compiler hints')
        self.hints=json.loads(hints)
        self.fmt,self.integer=map(self.fingerprint,self.hints['serializer'])
        self.ingress=self.incoming({INFO,DEC,CONS,SER,PEER,STAGE,CLONE,*self.like(CONS),
                                    *self.fmt,*self.integer})

    def contains(self,sec,q,n=1):
        return self.base[sec]<=q<=self.base[sec]+len(self.parts[sec])-n

    def got(self,symbol):
        return one((q for q,h in self.imports.items() if h==symbol and self.contains('.got',q)),
                   'import '+symbol)

    def ro(self,q,n):
        return self.get('.rodata',q,n)

    def rel(self,q,n):
        return self.get('.data.rel.ro',q,n)

    def literal(self,b):
        return one((self.base['.rodata']+x.start() for x in re.finditer(re.escape(b),self.parts['.rodata'])),
                   'literal '+repr(b))

    def loc(self,q):
        size,line,col=unpack_from('<QII',self.rel(q+8,16))
        return [self.ro(self.dyn[q],size).decode(),line,col]

    def raw(self,q):
        return self.c[q]['raw'] if q in self.c else self.body(q)

    def known(self,q):
        return operands(self.md,self.raw(q),q) if q in self.c else self.refs(q)

    def like(self,q):
        fields=tuple(sorted(set(self.known(q))|{k for k,h,d in self.c.get(q,{}).get('fields',[])}))
        return self.match(masked(self.raw(q),fields),fields)

    def fingerprint(self,spec):
        return [q for q in self.by_size[spec['size']]
                if sha(masked(self.body(q),spec['fields']))==spec['sha256']]

    def alt(self,q,k,vals):
        self.alts[q][k].update(vals)

    def emit(self,q,destinations,details):
        obj=self.c[q]
        keys=[k for k,h,d in obj['fields']]
        check(q not in self.plans and sorted(keys)==sorted(destinations),'field set '+hex(q))
        known={k:v for k,v in self.known(q).items() if k not in keys}
        b=bytearray(obj['raw'])
        records=[]
        for k,h,d in obj['fields']:
            dest=destinations[k]
            # Effective address of the instruction. Two Duration comparisons carry an imm8.
            tail=int(q==ABCI and d==-5)
            word=dest-q-k-4-tail
            pack_into('<i',b,k,word)
            row=dict(offset=k,kind=h,addend=d,tail=tail,destination=dest,word=word)
            if h==9:
                check(self.contains('.got',dest),'outside GOT')
                row['callee']=self.dyn.get(dest,self.imports.get(dest))
                check(row['callee'] is not None,'unresolved GOT')
            records.append(row)
        decoded=operands(self.md,bytes(b),q)
        for k,v in known.items():
            check(decoded.get(k)==v,'changed retained field')
        for k,v in destinations.items():
            if q==DROP and k in (97,209):
                check(q+k+4+i32(b,k)==q,'self edge')
            else:
                check(decoded.get(k)==v,'decode '+hex(q)+'+'+str(k))
        alts={k:sorted(v-{destinations[k]}) for k,v in self.alts[q].items()}
        self.plans[hex(q)]=dict(code=b.hex(),sha256=sha(b),fields=records,retained=known,
                               alternatives=alts,proof=details)

    def unanimous(self,q,peers,skip=()):
        out={}
        for k,h,d in self.c[q]['fields']:
            if k not in skip:
                out[k]=one((self.refs(p)[k] for p in peers),'peer conflict '+hex(q)+'+'+str(k))
        for k,v in self.known(q).items():
            if k not in {k for k,h,d in self.c[q]['fields']}:
                check(all(self.refs(p)[k]==v for p in peers),'retained field vs peers')
        return out

    def info(self):
        parent=one((p for p,k in self.ingress[INFO]),'field visitor parent')
        check(len(self.ingress[INFO])==2,'two caller edges')
        # The caller handles each duplicate key with mov eax,len and lea rcx,key.
        keys={4:b'coin',12:b'includeUsers',16:b'includeL4Details',20:b'includeTriggerOrders'}
        body=self.body(parent)
        loads={}
        for n,key in keys.items():
            loads[n]=one((k for k,q in self.refs(parent).items()
                          if k>=8 and body[k-8:k]==b'\xb8'+pack('<I',n)+b'\x48\x8d\x0d'
                          and self.ro(q,n)==key),'duplicate branch')
        ptr={n:self.refs(parent)[k] for n,k in loads.items()}
        # Cases are length 4*(i+1), including default at length 8.
        arms=[53,205,84,162,125]
        addr=self.base['.rodata']
        data=self.parts['.rodata']
        def match():
            for i in range(0,len(data)-19,4):
                if i32(data,i)+addr+i!=INFO+arms[0]:
                    continue
                if all(i32(data,i+j*4)+addr+i==INFO+d for j,d in enumerate(arms)):
                    yield addr+i
        table=one(match(),'switch')
        out={40:table,**{d+3:ptr[(j+1)*4] for j,d in enumerate(arms) if d!=205}}
        check(all(self.known(INFO)[k]==self.got('bcmp')for k in (68,99,140,177)),'key compares')
        for k in (56,87,128,165):
            self.alt(INFO,k,ptr.values())
        self.emit(INFO,out,dict(parent=parent,ingress=self.ingress[INFO],loads=loads,arms=arms))

    def evm(self):
        left,right=self.near(DEC)
        name=self.ro(self.refs(left)[14],12)
        check(name==b'EvmBlockWire','wire name')
        # Allow different stack sizes and slot displacements through the call at +108.
        def key(b):
            data=bytearray(masked(b[:113],(43,65,87,99,109)))
            for k in (4,5,19,23,34,39,51,56,61,73,78,83,95,107):
                data[k]=0
            return bytes(data)
        prefix=key(self.raw(DEC))
        peers=[p for p,n in self.sizes.items() if n>=113 and self.get('.text',p,4)==prefix[:4]
               and key(self.body(p))==prefix]
        check(right in peers,'adjacent U8 conversion')
        tag=b'enum '+name
        word=self.literal(tag)
        methods=[q for q in self.by_size[25] if self.refs(q).get(14)==word
                 and self.body(q)[18:]==b'\xba'+pack('<I',len(tag))+b'\xff\xe0']
        candidate={p-24:q for q in methods for p in self.slots[q]
                   if self.contains('.data.rel.ro',p-24,32) and self.rel(p-24,24)==pack('<QQQ',0,0,1)}
        # Infer the same code and table family as the adjacent U8 deserializer.
        table=self.refs(right)[43]
        method=self.dyn[table+24]
        selected=closest(candidate,lambda x:abs(x-table),'table family')
        check(candidate[selected]==closest(methods,lambda x:abs(x-method),'method family'),'non-local family')
        check(self.ro(self.refs(method)[14],28)==b'struct TransactionSignedWire','peer name')
        pairs=defaultdict(list)
        for p in peers:
            r=self.refs(p)
            pairs[r[87],r[109]].append(p)
        best=one(((a,b)for (a,b),ps in pairs.items() if right in ps),'adjacent decoder pair')
        out={43:selected,87:best[0],109:best[1]}
        for k in (65,99):
            out[k]=one((self.refs(p)[k]for p in peers),'shared invalid type')
        self.alt(DEC,43,candidate)
        for k in (87,109):
            self.alt(DEC,k,[self.refs(p)[k] for p in peers])
        self.emit(DEC,out,dict(parent=self.ingress[DEC],neighbor_names=[left,right],tables=candidate,
                               family=table,peer_pairs=[[a,b,ps]for (a,b),ps in pairs.items()]))

    def future(self):
        twins=self.like(CONS)
        check(len(twins)==2,'future peers')
        out=self.unanimous(CONS,twins,(21,120))
        shapes={k:self.like(self.refs(twins[0])[k]) for k in (21,120)}
        spans={}
        for p in [*twins,CONS]:
            incoming=self.ingress[p]
            lo,hi=min(incoming)[0],max(incoming)[0]
            spans[p]=[lo,hi,len(incoming)]
            for k,group in shapes.items():
                dst=one((q for q in group if lo<=q<=hi),'future caller span')
                if p==CONS:
                    out[k]=dst
                    self.alt(p,k,group)
                else:
                    check(self.refs(p)[k]==dst,'future control')
        check(self.refs(out[120])[9]==out[54] and self.refs(out[120])[36]==out[41] and
              self.refs(out[120])[75]==out[159],'cleanup destination')
        self.emit(CONS,out,dict(twins=twins,caller_spans=spans,caller_edges=self.ingress[CONS],
                                secondary_refs={k:self.refs(out[k]) for k in (21,120)}))

    def writer(self):
        candidates={}
        out={}
        for q in [*self.like(TID),TID]:
            tables=[]
            for end in self.slots[q]:
                if (self.contains('.data.rel.ro',end-40,48) and
                    self.sizes.get(self.dyn.get(end-16))==108 and self.sizes.get(self.dyn.get(end-8))==270 and
                    self.sizes.get(self.dyn.get(end-40))==21 and self.rel(end-32,16)==pack('<QQ',24,8)):
                    tables.append(end-40)
            if len(tables)<2:
                continue
            own=one((v for v in tables if self.dyn[v+24]<q<self.dyn[v]),'String writer family')
            candidates[q]=dict(tables=tables,selected=own)
            if q!=TID:
                check(self.refs(q)[9]==own and self.refs(q)[15]==self.known(TID)[15],'writer peer')
            else:
                out[9]=own
                self.alt(q,9,tables)
        check(len(candidates)>1,'multiple writer tables')
        self.emit(TID,out,dict(qualified=candidates,all_shapes=len(self.like(TID))))

    def error(self):
        peers=[]
        tables={}
        for end in self.slots[ERR]:
            at=end-32
            table=[self.dyn[at+k]for k in range(0,48,8)]
            check([self.sizes.get(p) for p in table[1:]]==[12,11,33,None,3],'ErrorVTable')
            peer=table[0]
            check(self.body(peer)[:18]==self.raw(ERR)[:18],'paired ErrorImpl destructor prefix')
            peers.append(peer)
            tables[at]=table
        outer=self.near(ERR)
        same=self.like(ERR)
        check(len(peers)==2 and all(self.body(p)[:18]==self.raw(ERR)[:18] for p in outer),'paired errors')
        dst=one((self.refs(q)[18]for q in [*peers,*outer]),'shared cleanup')
        self.alt(ERR,18,[self.refs(p)[18] for p in same])
        self.emit(ERR,{18:dst},dict(vtables=tables,neighbors=outer,twins=same))

    def serialize(self):
        caller=one((p for p,k in self.ingress[SER]),'account journal caller')
        check(len(self.ingress[SER])==1,'single parent')
        # The same parent makes two additional map-entry calls.
        sisters=sorted(q for q in self.refs(caller).values()
                       if q in self.sizes and self.sizes[q]<500 and
                       set(self.refs(q).values())&set(self.fmt))
        check(len(sisters)==2,'serializer sisters')
        common=set.intersection(*(set(self.refs(q).values())for q in sisters))
        esc=one(common&set(self.fmt),'key escaping')
        grow=one((q for q in common if self.sizes.get(q)==142 and q in self.refs(caller).values()),
                 'common grow helper')
        error=b'internal error: entered unreachable code'
        text=one((q for q in common if self.contains('.rodata',q) and self.ro(q,len(error))==error),
                 'common unreachable literal')
        loc=one((q for q in common if self.contains('.data.rel.ro',q) and
                 self.loc(q)[0].endswith('/serde_json/src/ser.rs') and self.loc(q)[1:]==[641,42]),
                'common unreachable location')
        panic=one((q for q in common if self.contains('.got',q) and self.sizes[self.dyn[q]]==18),'panic')
        # 17 interchangeable integer helpers. Use both linked layout orders.
        locs={q:self.refs(q)[299]for q in self.integer}
        near=closest(self.integer,lambda q:abs(q-SER),'itoa code')
        check(near==closest(self.integer,lambda q:abs(locs[q]-loc),'itoa location'),'layout disagreement')
        joint={}
        for q in self.integer:
            seen=[(p,k)for p,k in self.ingress[q]
                  if text in self.refs(p).values() and grow in self.refs(p).values()]
            if seen:
                joint[q]=seen
        check(near in joint,'no common integer users')
        d={88:esc,129:near,171:self.got('memcpy'),202:text,209:loc,220:panic,247:grow,287:grow,332:grow}
        self.alt(SER,88,self.fmt)
        self.alt(SER,129,self.integer)
        self.emit(SER,d,dict(ingress=self.ingress[SER],same_parent=sisters,common=sorted(common),
                            integer_locations=locs,integer_users_sharing_literal_and_reserve=joint))

    def common_format(self):
        for q in (HASH,ABCI):
            peers=self.like(q)
            check(len(peers)==(43 if q==HASH else 2),'format peers')
            self.emit(q,self.unanimous(q,peers),dict(peer_fdes=peers))

    def typed_format(self):
        text=b'\x0aValidator(\xc0\x01)\x00'
        target=self.literal(text)
        twins=self.like(PEER)
        check(len(twins)==9 and any(self.refs(q)[53]==target for q in twins),'validator peer')
        out=self.unanimous(PEER,twins,(53,))
        out[53]=target
        self.alt(PEER,53,[self.refs(q)[53]for q in twins])
        self.emit(PEER,out,dict(peer_tables={p:self.refs(p)[53]for p in twins},ingress=self.ingress[PEER]))
        names=(b'CertifiedTwoChain',b'CommitTx',b'CommitBlock',b'VoteTx',b'VoteBlock',b'Propose')
        lens=self.literal(pack('<6Q',*map(len,names)))
        starts=[p for p,q in self.dyn.items() if self.contains('.data.rel.ro',p,48) and
                self.contains('.rodata',q,len(names[0])) and self.ro(q,len(names[0]))==names[0]]
        table=one((p for p in starts if all(p+i*8 in self.dyn and
                   self.contains('.rodata',self.dyn[p+i*8],len(name)) and
                   self.ro(self.dyn[p+i*8],len(name))==name
                   for i,name in enumerate(names))),'stage table')
        self.alt(STAGE,23,starts)
        self.emit(STAGE,{12:lens,23:table},dict(ingress=self.ingress[STAGE],
                 names={name.decode():self.dyn[table+8*i] for i,name in enumerate(names)}))

    def drop(self):
        peers=self.like(DROP)
        edges={}
        for q in peers:
            edges[q]=one((q+k+4+i32(self.body(q),k) for k in (97,209)),'two equal recursive calls')
        roots=set(edges.values())
        check(len(peers)==12 and len(roots)==4 and DROP in roots and
              all(edges[p]==p for p in roots-{DROP}),'idempotent drop graph')
        d=self.unanimous(DROP,peers,(97,209))
        for k in (97,209):
            d[k]=DROP
            self.alt(DROP,k,roots)
        self.emit(DROP,d,dict(exterior_recursive_edges=edges))

    def expand(self):
        # Match external library code against earlier, independently linked Rust windows.
        linked={}
        evidence={}
        for tag in ('rust','update'):
            base=W/('RE-002-node115-blake3-'+tag+'-link')
            doc=json.loads((base/'linked-comparison.json').read_bytes())
            check(doc['target_sha256']==NODE,'dependency image')
            src=(base/'linked-code.bin').read_bytes()
            for r in doc['records']:
                n=r['length']
                b=src[r['offset']:r['offset']+n]
                for name in ('Platform6detect','Hasher6update','Hasher12final_output','OutputReader4fill'):
                    if name+'17h' not in r['symbol']:
                        continue
                    check(sha(b)==r['sha256'],'external Rust input')
                    p=one((x for x in self.by_size[n] if self.body(x)==b),'exact library body')
                    check(name not in linked,'duplicate definition')
                    linked[name]=p
                    evidence[name]=dict(artifact=tag,source_digest=sha(b),pc=p,n=n)
        def unique_got(q):
            return one((slot for slot in self.slots[q] if self.contains('.got',slot)),'linked GOT')
        slots={20:'Platform6detect',215:'Hasher6update',254:'Hasher12final_output',283:'OutputReader4fill'}
        out={}
        for k,name in slots.items():
            check(name+'17h' in self.hints['expand'][str(k)],'Rust symbol '+name)
            out[k]=linked[name] if k==254 else unique_got(linked[name])
        for k,sym in ((236,'memset'),(305,'memcpy')):
            check(self.hints['expand'][str(k)]==sym,'C import')
            out[k]=self.got(sym)
        # Disjoint table constructors and the unique contiguous 32-byte initialization vector.
        iv=self.literal(pack('<8I',0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
                             0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19))
        check(self.hints['expand']['62']==self.hints['expand']['77'],'constant symbol')
        out.update({62:iv,77:iv+16})
        constructors=[]
        for p in self.by_size[736]:
            if all(self.refs(p).get(k)==out[j]for k,j in
                   ((64,305),(152,236),(196,20),(226,62),(238,77),(369,215))):
                constructors.append(p)
        check(len(constructors)>=3,'separate constructor references')
        check(self.hints['expand']['324']==self.hints['expand']['386']=='_rjem_sdallocx','release symbol')
        out[324]=self.known(LTH)[386]
        self.alt(LTH,62,[iv+16])
        self.alt(LTH,77,[iv])
        self.alt(LTH,254,[self.dyn[self.refs(p)[385]]for p in constructors])
        self.emit(LTH,out,dict(links=evidence,constructors=constructors))

    def bridge(self):
        hints=self.hints['rayon']
        check('registry9in_worker' in hints['632'] and 'FnOnce9call_once' in hints['324'],'Rayon labels')
        # The root launcher and the recursive join are disjoint from this bridge.
        ingress=self.ingress[CLONE]
        launch=one((p for p,k in ingress if self.sizes[p]==137),'root dispatcher')
        getter=self.refs(launch)[34]
        registry=self.known(CLONE)[360]
        check(self.refs(launch)[56]==registry and self.sizes[getter]==17,'registry split')
        joins=sorted({p for p,k in ingress if self.sizes[p] in (964,983)})
        check(len(joins)==2 and self.refs(joins[0])[264]==self.refs(joins[1])[264],'join pair')
        callers=self.incoming(joins)
        tls=self.body(getter)[12:16]
        eligible=[p for q in joins for p,k in callers[q] if self.sizes[p]==164 and k==81 and
                  self.body(p)[15:19]==tls and self.refs(p)[33]==registry]
        worker=one(eligible,'in_worker frame')
        check(self.refs(worker)[81] in joins and 'global_registry' in hints['360'],'bridge graph')
        # par_iter_mut for 24-byte slots, zip consuming an array of 16-byte groups.
        # Each arm's source location is selected by the corresponding split_at_mut.
        src=Path('src/node115-db/checkpoint-hash/dispatch.rs').read_text()
        check('.par_iter_mut()' in src and '.zip(groups)' in src and '; 59]' in src,'slot model')
        check('DrainProducer::new' in (PUBLIC/'array.rs').read_text(),'array producer')
        d={324:getter,632:worker}
        region={}
        panic=self.known(CLONE)[686]
        check(panic==self.known(CLONE)[711],'panic functions')
        # Find every immediately neighboring bridge with the same TLS, registry and split panic.
        for p in self.near(CLONE,32):
            body=self.body(p)
            if b'\xbe\x13\0\0\0\xff\x15' not in body:
                continue
            refs=self.refs(p)
            if getter not in refs.values() or registry not in refs.values():
                continue
            for k,a in refs.items():
                if a==panic and body[k-7:k]==b'\xbe\x13\0\0\0\xff\x15' and k-11 in refs and k-18 in refs:
                    literal=refs[k-18]
                    if self.ro(literal,9)==b'mid > len':
                        region[p]=[literal,refs[k-11],self.loc(refs[k-11])]
        chosen=[]
        for file,line,col in [('slice/mod.rs',984,40),('vec.rs',221,35)]:
            expected=['/home/ubuntu/hl/code_Mainnet/z_vendor/rayon/src/'+file,line,col]
            check((PUBLIC/file).read_text().splitlines()[line-1][col-1:].startswith('split_at_mut('),
                  'Rayon location')
            addresses=[v[1]for v in region.values()if v[2]==expected]
            check(len(addresses)>1,'missing source corroboration')
            chosen.append(one(addresses,file))
        literal=one((v[0]for v in region.values()),'local split literal')
        d.update({668:literal,675:chosen[0],693:literal,700:chosen[1]})
        for k in (675,700):
            self.alt(CLONE,k,[v[1]for v in region.values()])
        self.alt(CLONE,632,[p for q in joins for p,k in callers[q]])
        self.emit(CLONE,d,dict(bridge_ingress=ingress,join_ingress=callers,worker_tls=tls.hex(),
                               neighbors=region,arm_order=['slots','groups']))

    def solve(self):
        self.info()
        self.evm()
        self.future()
        self.writer()
        self.error()
        self.serialize()
        self.common_format()
        self.typed_format()
        self.drop()
        self.expand()
        self.bridge()
        check(set(self.plans)==set(map(hex,ROOTS)) and len(self.hidden)==3*len(ROOTS),'full plan')
        return canon(dict(node=NODE,inputs=sha((HERE/'compiler.json').read_bytes()),hints=HINTS,
                         hidden=sorted(self.hidden),plan=self.plans))


def predict(fill):
    plan=Plan(fill)
    try:
        return plan.solve()
    finally:
        plan.refs.cache_clear()
        plan.match.cache_clear()


if __name__=='__main__':
    a=predict(0xcc)
    b=predict(0x55)
    check(a==b,'redaction changed output')
    if sys.argv[1:]==['--record']:
        (HERE/'prediction.json').write_bytes(a)
    else:
        check(not sys.argv[1:] and a==(HERE/'prediction.json').read_bytes(),'prediction replay')
    print('PASS both redactions, 13 code windows, 13 index rows and 13 FDEs',sha(a))
