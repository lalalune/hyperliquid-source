"""Generate all five links jointly using only unlinked Rust + a redacted ELF view."""
from bisect import bisect_left
from collections import defaultdict
from functools import cache
import re
from struct import iter_unpack, unpack_from, pack, pack_into

import capstone as cs
from inputs import ROOTS, FIX, OPTIONAL, BLOB, VISIT, DROP, NODE, require, sha, canon


def single(xs, why):
    choices = sorted(set(xs))
    require(len(choices) == 1, why+' got '+str([hex(x) for x in choices[:20]]))
    return choices[0]


def hx(xs):
    return [hex(q) for q in sorted(xs)]


def offsets(kv):
    return {str(k):hex(x) for k,x in sorted(kv.items())}


def calls(md, data, a):
    out = {}
    for ins in md.disasm(data,a):
        for op in ins.operands:
            if op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP:
                k = ins.address-a+ins.disp_offset
                dest = ins.address+ins.size+op.mem.disp
            elif op.type == cs.CS_OP_IMM and (ins.group(cs.CS_GRP_CALL) or ins.group(cs.CS_GRP_JUMP)):
                k = ins.address-a+ins.imm_offset
                dest = op.imm
                if a <= dest < a+len(data):
                    continue
            else:
                continue
            out[k] = dict(offset=k, pc=hex(ins.address), op=ins.mnemonic,
                          raw=ins.bytes.hex(), destination=hex(dest))
    return out


class Search:
    def __init__(self, image, compiled, typed):
        self.image, self.c, self.t = image, compiled, typed
        self.fd = {a:r['end']-a for a,r in image.fdes.items()}
        require(not set(ROOTS).intersection(self.fd), 'held FDE')
        self.addresses = sorted(self.fd)
        self.sizes = defaultdict(list)
        for a in self.addresses:
            self.sizes[self.fd[a]].append(a)
        self.md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
        self.md.detail = True
        self.ro, self.buf = self.section('.rodata')
        self.data, self.const = self.section('.data.rel.ro')
        self.rel = {slot:value for slot,k,value in iter_unpack('<QQq',self.section('.rela.dyn')[1]) if k==8}
        self.notes = defaultdict(dict)
        self.expected = {}
        for slot,fn in self.rel.items():
            base = slot-24
            if self.fd.get(fn) in (25,75) and self.metadata(base,24)==pack('<QQQ',0,0,1) and all(
                    base+d not in self.rel for d in (0,8,16)):
                self.expected[base] = fn

    def section(self,key):
        r = self.image.secs[key]
        return r['address'], self.image.data[r['offset']:r['offset']+r['size']]

    def metadata(self, address, n):
        off = address-self.data
        return self.const[off:off+n] if off >= 0 else b''

    def literal(self, address, prefix):
        return address >= self.ro and self.buf.startswith(prefix,address-self.ro)

    def body(self,a):
        return self.image.body(a,self.fd[a])

    def neighbors(self,a):
        i = bisect_left(self.addresses,a)
        return self.addresses[i-1:i+1]

    @cache
    def refs(self, a):
        return {k:int(r['destination'],16) for k,r in calls(self.md,self.body(a),a).items()}

    @cache
    def match(self, source, fields):
        out = []
        for a in self.sizes[len(source)]:
            raw = bytearray(self.body(a))
            for k in fields:
                raw[k:k+4] = bytes(4)
            if source == raw:
                out.append(a)
        return out

    def peers(self,a):
        return self.match(self.c[a]['raw'],tuple(k for k,_,_ in self.c[a]['fields']))

    def child(self,a,k):
        return self.t[a]['children'][k]

    def candidates(self,a,k):
        r = self.child(a,k)
        return self.match(bytes.fromhex(r['raw']),tuple(i for i,*_ in r['relocations']))

    def incoming(self, wanted, lea=False):
        # Byte seeding is just a filter. Each hit must be reached by a linear
        # decode of the disjoint caller starting at an actual FDE.
        out = defaultdict(list)
        pre = re.compile(rb'[\x48-\x4f]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]' if lea else rb'[\xe8\xe9]')
        for a in self.addresses:
            data = self.body(a)
            for m in pre.finditer(data):
                k = m.end()
                if k+4 > len(data):
                    continue
                dest = a+k+4+unpack_from('<i',data,k)[0]
                if dest in wanted and self.refs(a).get(k) == dest:
                    out[dest].append((a,k))
        return out

    def switch(self,a,peers=()):
        if a == DROP:
            entries = []
            for p in peers:
                base = self.refs(p)[30]
                vals = unpack_from('<4i',self.buf,base-self.ro)
                entries.append(tuple(base+v-p for v in vals))
            require(len(set(entries))==1 and len(entries)==8,'drop switch consensus')
            labels = list(entries[0])
        else:
            row = self.child(a,135)
            require(row==self.child(a,201) and bytes.fromhex(row['raw'])==bytes(972)
                    and len(row['relocations'])==243, 'split table size')
            labels = []
            for j,(k,kind,add,sym) in enumerate(row['relocations']):
                require(k==4*j and kind==2 and sym==self.t[a]['row']['section'],'split table symbol')
                labels.append(add - k + (900 if k>=900 else 0))
        starts = {i.address for i in self.md.disasm(self.c[a]['raw'],0)}
        require(set(labels).issubset(starts),'switch instruction targets')
        first = a+labels[0]
        found = []
        for j,(v,) in enumerate(iter_unpack('<i',self.buf[:len(self.buf)//4*4])):
            pos = self.ro+4*j
            if v+pos==first and all(pos+(900 if i>=225 else 0)+unpack_from('<i',self.buf,4*j+4*i)[0]==a+off
                                    for i,off in enumerate(labels)):
                found.append(pos)
        base = single(found,'complete .rodata switch')
        self.notes['tables'][hex(a)] = dict(base=hex(base), labels=labels, count=len(labels),
                                             split=len(labels)==243,
                                             digest=sha(self.buf[base-self.ro:base-self.ro+4*len(labels)]))
        return {30:base} if a==DROP else {135:base,201:base+900}

    def destructor(self):
        peers = self.peers(DROP)
        out = self.switch(DROP,peers)
        q = single([self.refs(p)[k] for p in peers for k,h,_ in self.c[DROP]['fields'] if h==9],
                   'drop release slot')
        require(self.fd.get(self.rel.get(q))==165,'drop release body')
        self.notes['destructor'] = dict(peers=hx(peers), release=hex(self.rel[q]),slot=hex(q))
        out.update({k:q for k,h,_ in self.c[DROP]['fields'] if h==9})
        return out

    def descriptors(self,a):
        short = b'failed to fill whole buffer'
        source = b'/home/ubuntu/hl/code_Mainnet/z_vendor/rmp-serde/src/decode.rs'
        nb = self.neighbors(a)
        out, notes = {}, {}
        for k,h,_ in self.c[a]['fields']:
            if h!=2 or k in (135,201):
                continue
            row = self.child(a,k)
            val = bytes.fromhex(row['raw'])
            length, line, col = unpack_from('<QII',val,8)
            is_short = length==len(short) and line==37 and col==0
            require(is_short or (length in (44,61) and 560 <= line <= 625),'source descriptor')
            content = short if is_short else source
            seen = [(p,off,d) for p in nb for off,d in self.refs(p).items()
                    if self.literal(self.rel.get(d,0),content)
                    and self.metadata(d+8,16)==pack('<QII',len(content),line,col)]
            out[k] = single([d for p,off,d in seen],'descriptor location')
            notes[str(k)] = dict(line=line,column=col,literal=content.decode(),
                                 xrefs=[[hex(p),off] for p,off,_ in seen])
        self.notes['descriptors'][hex(a)] = notes
        return out

    def fixed_expected(self,base):
        fn = self.expected.get(base)
        if self.fd.get(fn)!=75:
            return False
        refs = self.refs(fn)
        return (self.literal(refs.get(14,0),pack('<Q',20)) and
                self.literal(refs.get(38,0),pack('<Q',40)) and
                self.literal(refs.get(55,0),b'\xc0. bytes, represented as a hex string of'))

    def plain_expected(self,base,what):
        fn = self.expected.get(base)
        return self.fd.get(fn)==25 and self.literal(self.refs(fn).get(14,0),what)

    def visitor(self):
        name = b'struct TransactionSignedWire'
        require(name[7:].decode() in self.child(VISIT,39)['relocations'][0][3],
                'typed transaction visitor')
        prev = self.neighbors(VISIT)[0]
        out = {k:self.refs(prev)[k] for k in (61,83,95,105)}
        custom = self.refs(0x1968f20)[1084]
        require(out[105]==custom and self.rel[out[61]] in self.candidates(VISIT,61)
                and all(out[k] in self.candidates(VISIT,k) for k in (83,105))
                and self.literal(out[95],bytes.fromhex(self.child(VISIT,95)['raw'])),
                'adjacent rmp formatting')
        candidates = {p for p in self.expected if self.plain_expected(p,name)}
        incoming = self.incoming(candidates,lea=True)
        records = {}
        for p in sorted(candidates):
            siblings = [(q,k) for q,k in incoming[p] if all(
                self.refs(q).get(k+off-39)==dest for off,dest in out.items())]
            records[hex(p)] = dict(method=hex(self.expected[p]),
                                   incoming=[[hex(q),k] for q,k in incoming[p]],
                                   siblings=[[hex(q),k] for q,k in siblings])
        out[39] = single([int(q,16) for q,r in records.items() if r['siblings']],
                         'transaction Expected')
        require(len(records[hex(out[39])]['siblings'])==4,'transaction siblings')
        self.notes['visitor'] = dict(previous=hex(prev),tables=records)
        return out

    def bytes_peers(self):
        valid = {k:set(self.candidates(BLOB,k)) for k in (453,1250,1489,2061)}
        peers = [p for p in self.sizes[2070] if all(self.refs(p).get(j) in valid[k]
                 for j,k in ((436,453),(826,1250),(1360,1250),(1446,1489),(1994,2061)))]
        require(len(peers)==2,'two Bytes peers')
        return peers

    def shared(self,a,peers):
        # The shorter Bytes specialization differs between these anchors.
        # The two seven-site panic tails have equal internal spacing.
        out, sources = {}, {}
        require(len(peers)==2,'two numeric peers')
        for k,h,_ in self.c[a]['fields']:
            if h!=9 and self.t[a]['fields'][k]!='_Unwind_Resume':
                continue
            j = k if a==FIX else {167:169,1369:1337}.get(k,k-67)
            q = single([self.refs(p)[j] for p in peers],'peer shared link')
            if h==9:
                dest = self.rel.get(q)
                require(dest in self.fd,'live GOT target')
                if not (k==167 and a==BLOB):
                    require(dest in self.candidates(a,k),'linked child shape')
                label = self.t[a]['fields'][k]
                for token,text in [('sub_overflow',b'attempt to subtract with overflow'),
                                   ('add_overflow',b'attempt to add with overflow')]:
                    if token in label:
                        require(self.literal(self.refs(dest)[10],text),'overflow operation')
            out[k],sources[k] = q,j
        n = self.rel[out[167]]
        children = {d for d in self.refs(n).values() if d in self.fd}
        require(len(children)==12,'numeric callback count')
        table = single([self.refs(p)[min(self.refs(p))] for p in children],'numeric Expected')
        check = (self.fixed_expected(table) if a==FIX else
                 self.plain_expected(table,b'a variable number of bytes represented'))
        require(check,'numeric Expected type')
        note = dict(peers=hx(peers),shape_candidates=len(self.candidates(a,167)),numeric=hex(n),
                    callback_type=hex(table), callbacks=hx(children),
                    peer_offsets={str(k):j for k,j in sources.items()})
        if a==BLOB:
            wrong = single(self.candidates(a,167),'sole 718-byte lookalike')
            tb = self.refs(self.refs(wrong)[79])[40]
            require(self.plain_expected(tb,b'struct EvmRpcConfig') and n!=wrong,
                    'shape-only false positive')
            note['rejected_shape_only'] = dict(address=hex(wrong),table=hex(tb),
                                               method=hex(self.expected[tb]),literal='struct EvmRpcConfig')
        self.notes['shared'][hex(a)] = note
        return out

    def drops(self,a):
        k = 1764 if a==FIX else 1466
        neighbors = self.neighbors(a)
        seen = [[q for q in self.refs(p).values() if self.fd.get(q)==56] for p in neighbors]
        require(all(seen),'both disjoint error-drop callers')
        err = single(seen[0]+seen[1],'error drop consensus')
        note = dict(neighbors=hx(neighbors), references=[len(l) for l in seen],
                    compiler_siblings=hx(self.candidates(a,k)), qualified=hex(err))
        self.notes['drop_error'][hex(a)] = note
        io = self.refs(err)[30]
        if a==FIX:
            require(err in self.candidates(a,k) and self.fd[io]==206,'by-value io drop')
            return {j:err for j in (1764,1998,2020,2037)}

        # The cleanup specialization in this unit passes &mut Error. Only the
        # *child search* admits the observed ADD instead of MOV. Neither
        # substitution nor child is part of the five compiler bodies.
        def indirect(j,at,delta):
            row = self.child(a,j)
            pat = bytearray.fromhex(row['raw'])
            require(pat[at:at+4]==bytes([0x48,0x8b,0x7f,delta]),'mov input')
            pat[at:at+4] = bytes([0x48,0x83,0xc7,delta])
            return self.match(bytes(pat),tuple(pos for pos,*_ in row['relocations']))
        cohort = indirect(1466,25,8)
        results = indirect(2061,31,16)
        require(err in cohort and err not in self.candidates(a,k) and self.fd[io]==209
                and self.body(io)[8:11]==b'\x48\x8b\x07','borrowed io drop')
        selected = single([p for p in results if self.refs(p)[36]==io],'io cohort')
        require(self.refs(selected)[79]==self.refs(err)[51],'drop free slot')
        note.update(value_result=hx(self.candidates(a,2061)),borrowed_error=hx(cohort),
                    borrowed_result=hx(results), common_io=hex(io), selected=hex(selected))
        return {1466:err,2061:selected,2076:selected,2119:selected}

    def fixed(self):
        peers = self.peers(FIX)
        out = {**self.switch(FIX),**self.descriptors(FIX),**self.shared(FIX,peers),**self.drops(FIX)}
        custom = self.refs(0x1968f20)[1084]
        require(out[953]==out[1186]==self.refs(0x1968f20)[100],'archive short read')
        notes = self.notes['fixed']
        for k in (301,1603):
            candidates = self.candidates(FIX,k)
            possible = [p for p in candidates if self.fixed_expected(self.refs(p)[26])]
            out[k] = single([p for p in possible if self.refs(p)[92]==custom],'archive FixedVisitor<20>')
            notes[str(k)] = dict(shape=len(candidates),size_twenty=hx(possible))
        table = single([self.refs(out[k])[26] for k in (301,1603)],'Expected pair')
        number = self.refs(self.expected[table])[14]
        out[439] = single(self.candidates(FIX,439),'fixed seq')
        require(self.refs(out[439])[343]==out[953],'fixed seq short read')
        for k in (1402,1501):
            near = self.candidates(FIX,k)
            out[k] = single([p for p in near if abs(p-out[439])<8192],'fixed sibling')
            notes[str(k)] = hx(near)
        for k,j in ((439,473),(1501,1632)):
            helper = self.refs(out[k])[j]
            require(self.fd[helper]==168 and self.refs(helper)[18]==number and
                    self.literal(self.refs(helper)[42],b'\x08exactly \xc0\x06 bytes'),'array length 20')
        fmt = self.refs(out[1402])[94]
        array = self.candidates(FIX,1706)
        out[1706] = out[1878] = single([q for q in array if self.refs(q)[57]==self.refs(fmt)[137]],
                                        'shared formatting table')
        require(self.literal(self.refs(out[1706])[69],b'could not convert slice to array'),
                'slice diagnostic')
        notes.update(table=hex(table),method=hex(self.expected[table]),number=hex(number),
                     seq=hex(out[439]),custom=hex(custom),conversion=hx(array),formatter=hex(fmt))
        return out

    def optional(self,fixed):
        target = self.child(OPTIONAL,169)
        require(target['section']==self.t[FIX]['row']['section']
                and target['raw']==self.t[FIX]['row']['raw']
                and target['relocations']==self.t[FIX]['row']['relocations']
                and self.t[OPTIONAL]['fields'][70]==self.t[FIX]['fields'][953],
                'typed Option<Address>')
        q = self.neighbors(OPTIONAL)[0]
        require(fixed[953] in self.refs(q).values(),'option short read neighbor')
        self.notes['option'] = dict(same_compiler_section=target['section'],neighbor=hex(q))
        return {70:fixed[953],169:FIX}

    def maps(self,peers,string):
        # Test the distinct, live entry assumption on *both* disjoint pairs
        # before applying it to the third. Keep the other candidate in full.
        maps = defaultdict(list)
        expected = b'a variable number of bytes represented'
        for p in self.candidates(BLOB,304):
            if self.plain_expected(self.refs(p)[30],expected):
                maps[self.refs(p)[96]].append(p)
        require(len(maps)==3 and all(len(group)==2 for group in maps.values()),'three Bytes map pairs')
        incoming = self.incoming({p for pair in maps.values() for p in pair})
        strings = {self.refs(p)[329]:p for p in self.candidates(BLOB,1489)}
        ours = self.refs(string)[329]
        require(len(strings)==3 and set(maps)==set(strings),'byte-string helper families')
        used = []
        for custom,pair in maps.items():
            cohort = self.notes['map'][hex(custom)] = {}
            for method in pair:
                cohort[hex(method)] = []
                for p,k in incoming[method]:
                    n = sum(q==strings[custom] for q in self.refs(p).values())
                    require((n==2 and self.fd[p] in (1605,1760) and k in (543,544)) or
                            (n==1 and p in peers and k==297),'Bytes map users')
                    if p in peers:
                        used.append(p)
                    cohort[hex(method)].append(dict(start=hex(p),offset=k,string_uses=n))
            require(sorted(len(incoming[p]) for p in pair)==([0,1] if custom==ours else [1,1]),
                    'distinct live map entries')
        require(sorted(used)==sorted(peers),'two outside byte maps')
        selected = single([p for p in maps[ours] if not incoming[p]],'remaining live map')
        table = self.refs(selected)[30]
        require(self.notes['shared'][hex(BLOB)]['callback_type']==hex(table),'Bytes map type')
        newtype = single([p for p in self.candidates(BLOB,1759) if self.refs(p)[30]==table
                          and self.refs(p)[96]==ours],'Bytes newtype')
        self.notes['bytes']['map_assumption'] = 'Separate live map entries as in both outside pairs'
        self.notes['bytes']['alternative'] = hex(single(set(maps[ours])-{selected},'map alternative'))
        return {304:selected,1759:newtype}

    def variable(self):
        peers = self.bytes_peers()
        out = {**self.switch(BLOB),**self.descriptors(BLOB),**self.shared(BLOB,peers),**self.drops(BLOB)}
        out[1599] = single(self.candidates(BLOB,1599),'Bytes visitor anchor')
        for k in (453,1250,1489):
            options = self.candidates(BLOB,k)
            out[k] = single([p for p in options if abs(p-out[1599])<4096],'Bytes local visitors')
            self.notes['bytes'][str(k)] = hx(options)
        out[1392] = out[1250]
        require(self.refs(out[453])[383]==out[869]==out[1151],'Bytes seq short read')
        out.update(self.maps(peers,out[1489]))
        return out

    def run(self):
        fixed = self.fixed()
        placements = {FIX:fixed,OPTIONAL:self.optional(fixed),BLOB:self.variable(),
                      VISIT:self.visitor(), DROP:self.destructor()}
        bodies = {}
        for a,links in placements.items():
            data = bytearray(self.c[a]['raw'])
            log,symbols = [],{}
            require(set(links)=={k for k,_,_ in self.c[a]['fields']},'all and only linker fields')
            for k,h,v in self.c[a]['fields']:
                base = links[k]-v-4
                value = base+v-(a+k)
                require(data[k:k+4]==bytes(4),'zero compiler operand')
                pack_into('<i',data,k,value)
                if a!=DROP:
                    name = self.t[a]['fields'][k]
                    require(symbols.setdefault(name,base)==base,'one address per unlinked symbol')
                log.append(dict(offset=k,kind=h,addend=v,base=hex(base),displacement=value,
                                destination=hex(links[k])))
            bodies[a] = bytes(data)
            self.notes['placements'][hex(a)] = dict(length=len(data),unlinked_sha256=sha(self.c[a]['raw']),
                                                    assigned=log,placed_sha256=sha(data))
        return bodies, dict(self.notes,target_sha256=NODE)

    def correction(self,system,original):
        # Do not consult the old destination. Prove the element type from
        # the external vector code and independent sequence arm.
        rows = system['roots']
        def name(label,offset):
            sym, = [s for k,h,v,s in rows[label]['relocations'] if k==offset]
            return sym

        def candidates(label):
            r = rows[label]
            return self.match(bytes.fromhex(r['raw']), tuple(x[0] for x in r['relocations']))

        for p,k,q in [('vector',1203,'binary'),('vector',440,'array'),
                      ('array',203,'inner'),('binary',271,'deserialize')]:
            require(name(p,k)==rows[q]['symbol'],'typed vector graph')
        entry = rows['deserialize']
        other = rows['system']
        require(entry['symbol']!=other['symbol'] and entry['section']!=other['section'] and
                all(entry[k]==other[k] for k in ('raw','relocations','object_frame'))
                and bytes.fromhex(entry['raw'])==self.c[VISIT]['raw'] and
                [(k,h,v) for k,h,v,_ in entry['relocations']]==self.c[VISIT]['fields'],
                'typed system u8 methods')
        table = system['sections'][name('deserialize',39)]
        literal = bytes.fromhex(system['sections'][name('method',14)]['raw'])
        require(table['relocations']==[[24,1,0,rows['method']['symbol']]]
                and literal==b'struct SystemTxWire','SystemTxWire unlinked table')
        binary = single(candidates('binary'),'unique binary visitor')
        array = single(candidates('array'),'unique array visitor')
        inner = single(candidates('inner'),'unique SystemTxWire reader')
        vector = single([p for p in candidates('vector') if self.refs(p).get(440)==array and
                         self.refs(p).get(1203)==binary],'coherent vector')
        require(self.refs(binary)[271]==VISIT and self.refs(array)[203]==inner and
                self.refs(0x1968f20)[2292]==self.refs(0x1968f20)[8001]==vector,
                'archive vector calls')
        siblings = {k:self.refs(inner)[k] for k in (5378,5920,6569,7607)}
        anchor = {k:self.refs(self.neighbors(VISIT)[0])[k] for k in (61,83,95,105)}
        candidates_by_type = {p for p in self.expected if self.plain_expected(p,literal)}
        verified = []
        for k,p in siblings.items():
            require('SystemTxWire' in name('inner',k),'SystemTxWire variant')
            link = self.refs(p)
            pos = min(link)
            require(link[pos] in candidates_by_type and all(link[pos+j-39]==d for j,d in anchor.items()),
                    'system error formatter family')
            verified.append(link[pos])
        selected = single(verified,'system Expected choice')
        method = self.expected[selected]
        require(len(set(siblings.values()))==3 and method in candidates('method') and
                self.metadata(selected,32)==bytes.fromhex(table['raw']),'three system siblings')
        dest = {39:selected,**anchor}
        # Both target and historical assignment are excluded from the selection.
        # Only the four unaffected placements from the recorded run are retained.
        data = bytearray.fromhex(entry['raw'])
        assigned = []
        for k,h,v,_ in entry['relocations']:
            base = dest[k]-v-4
            value = base+v-(VISIT+k)
            pack_into('<i',data,k,value)
            assigned.append(dict(offset=k,kind=h,addend=v,base=hex(base),displacement=value,
                                 destination=hex(dest[k])))
        graph = dict(vector=hex(vector),binary=hex(binary),array=hex(array),inner=hex(inner),
                     symbols={p:r['symbol'] for p,r in rows.items()},siblings=offsets(siblings),
                     tables=hx(candidates_by_type),table=hex(selected),method=hex(method),
                     literal=literal.decode())
        placements = dict(original['placements'])
        placements[hex(VISIT)] = dict(length=len(data),unlinked_sha256=sha(bytes.fromhex(entry['raw'])),
                                      assigned=assigned,placed_sha256=sha(data))
        plan = dict(original,visitor=graph,placements=placements,initial_sha256=sha(canon(original)))
        return bytes(data), plan
