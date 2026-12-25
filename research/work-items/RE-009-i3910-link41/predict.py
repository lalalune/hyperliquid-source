"""Prediction receives only the redacted image and the compiler inputs."""
from collections import Counter, defaultdict
from functools import cache
import json
import re
from struct import iter_unpack, pack_into, unpack_from

import capstone as cs
from inputs import HERE, canonical, ROOTS, HEADER, MAP, INTO, SERIAL, CONCAT, CONTAINS, MIME, DEBUG, SOME, BUF, TUPLE, PRINT, FLUSH, DISPLAY, frame, sha
from unwind_compare_115 import require


def one(values, why):
    s = set(values)
    require(len(s) == 1, f'{why} has {len(s)} candidates')
    return next(iter(s))


def place(row, a, targets):
    b = bytearray.fromhex(row['raw'])
    assignments = []
    require(set(targets) == {f[0] for f in row['fields']}, 'complete prediction')
    for k, kind, add in row['fields']:
        target = targets[k]
        # A PC-relative relocation can point inside the named object.
        symbol = target - (add+4)
        d = symbol + add - (a+k)
        pack_into('<i', b, k, d)
        assignments.append(dict(offset=k, kind=kind, addend=add, symbol_base=hex(symbol),
                                destination=hex(target), displacement=d))
    return bytes(b), assignments


class Search:
    def __init__(self, t, compiler):
        self.t = t
        self.compiled = compiler
        self.fd = {a: row['end']-a for a, row in t.fdes.items()}
        require(set(ROOTS).isdisjoint(self.fd), 'withheld FDE entered search')
        self.bylen = defaultdict(list)
        for a, n in self.fd.items():
            self.bylen[n].append(a)
        self.md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
        self.md.detail = True
        self.rel = {loc: value for loc, kind, value in iter_unpack('<QQq', self.section('.rela.dyn')[1])
                    if kind == 8}
        self.slots = defaultdict(list)
        for slot, value in self.rel.items():
            self.slots[value].append(slot)
        self.ro, self.content = self.section('.rodata')
        self.got, table = self.section('.got')
        self.got_end = self.got + len(table)
        self.notes = defaultdict(dict)
        self.alternatives = defaultdict(dict)

    def section(self, key):
        q = self.t.secs[key]
        return q['address'], self.t.data[q['offset']:q['offset']+q['size']]

    def raw(self, a):
        return self.t.body(a, self.fd[a])

    @cache
    def refs(self, a):
        found = {}
        end = a
        for i in self.md.disasm(self.raw(a), a):
            end = i.address + i.size
            for op in i.operands:
                if op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP:
                    found[i.address-a+i.disp_offset] = (i.mnemonic, end+op.mem.disp)
                elif op.type == cs.CS_OP_IMM and i.mnemonic in ('call', 'jmp') and not (
                        a <= op.imm < a+self.fd[a]):
                    found[i.address-a+i.imm_offset] = (i.mnemonic, op.imm)
        require(end == a+self.fd[a], f'linear decode {a:x}')
        return found

    def edge(self, a, k):
        op, dest = self.refs(a)[k]
        self.notes['external'][f'{a:x}+{k}'] = [op, hex(dest)]
        return dest

    def calls(self, a):
        return {v for op, v in self.refs(a).values() if op in ('call', 'jmp') and v in self.fd}

    def same(self, *items):
        return one((self.edge(a, k) for a, k in items), 'external agreement')

    def literal(self, addr, symbol):
        return self.ro <= addr < self.ro+len(self.content) and self.content.startswith(symbol, addr-self.ro)

    def uses(self, a, prefix):
        return any(self.literal(dest, prefix) for _, dest in self.refs(a).values())

    def record(self, addr, prefix):
        return addr in self.rel and self.literal(self.rel[addr], prefix)

    def expected(self, a, text):
        return {dest for _, dest in self.refs(a).values()
                if self.rel.get(dest+24) in self.fd and self.uses(self.rel[dest+24], text)}

    def grouped(self, body, offsets):
        def normalize(b):
            out = bytearray(b)
            for k in offsets:
                out[k:k+4] = bytes(4)
            return bytes(out)
        template = normalize(body)
        return sorted(h for h in self.bylen[len(body)] if normalize(self.raw(h)) == template)

    @cache
    def peers(self, a):
        doc = self.compiled[a]
        candidates = self.grouped(bytes.fromhex(doc['raw']), [v[0] for v in doc['fields']])
        return candidates

    @cache
    def analogs(self, a):
        return self.grouped(self.raw(a), list(self.refs(a)))

    def scan(self, targets, lo=0, hi=1 << 64, sizes=None, rip=False):
        # Byte filter is a superset. Re-decode from the complete disjoint
        # FDE start before accepting any call, branch or RIP-relative LEA.
        pre = re.compile(rb'[\x48-\x4f]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]'
                         if rip else rb'\xe8|\xe9')
        hits = defaultdict(list)
        for a, size in self.fd.items():
            if not lo <= a < hi or (sizes and size not in sizes):
                continue
            b = self.raw(a)
            for m in pre.finditer(b):
                k = m.end()
                if k+4 > size:
                    continue
                dest = a+k+4+unpack_from('<i', b, k)[0]
                if dest not in targets:
                    continue
                op, addr = self.refs(a).get(k, ('', None))
                if addr == dest and op in (('lea',) if rip else ('call', 'jmp')):
                    hits[dest].append((a, k))
        return hits

    def alt(self, a, label, **kw):
        self.alternatives[hex(a)][label] = {k[1:]: hex(v) for k, v in kw.items()}

    def imm(self, a, offset, n):
        body = self.raw(a) if a in self.fd else bytes.fromhex(self.compiled[a]['raw'])
        insn = next(i for i in self.md.disasm(body, 0) if i.address == offset)
        require(any((op.type == cs.CS_OP_IMM and op.imm == n) or
                    (op.type == cs.CS_OP_MEM and op.mem.disp == n) for op in insn.operands),
                f'operand {a:x}+{offset}')
        self.notes['operands'][f'{a:x}+{offset}'] = [insn.mnemonic, insn.op_str]

    def setup(self):
        probes = json.loads((HERE/'probe.json').read_bytes())
        self.obj = {key:x for obj in probes.values() for key,x in obj['records'].items()}
        dynamic = list(self.t._symtab('.dynsym', '.dynstr'))
        self.imports = {dynamic[m >> 32][0]: slot for slot,m,add in
                        iter_unpack('<QQq',self.section('.rela.dyn')[1]) if m & 0xffffffff == 6}
        self.info = self.t.secs['.data.rel.ro']
        self.notes['imports'] = {k:hex(self.imports[k]) for k in ['bcmp','memcpy','memmove','memset']}
        self.notes['probe'] = sha(canonical(probes))
        self.notes['compiled'] = sha(canonical(self.compiled))

    def mem(self, pos, n):
        sec = self.info
        off = pos-sec['address']
        require(0 <= off <= sec['size']-n, 'read-only table extent')
        start = sec['offset']+off
        return self.t.data[start:start+n]

    def occurrences(self, fragment, align=1):
        start, res = 0, []
        while True:
            k = self.content.find(fragment, start)
            if k == -1:
                return res
            if (k+self.ro) % align == 0:
                res.append(k+self.ro)
            start = k+1

    def copies(self, tag):
        x = self.obj[tag]
        hits = self.grouped(bytes.fromhex(x['raw']), [q[0] for q in x['fields']])
        self.notes['compiler_search'][tag] = list(map(hex,hits))
        return hits

    def symbol(self, tag):
        a = one(self.copies(tag), 'compiler match '+tag)
        require(set(self.refs(a)) == {k for k,*args in self.obj[tag]['fields']},
                'all disjoint compiler sites '+tag)
        return a

    def slot(self, value):
        return one((q for q in self.slots[value] if self.got <= q < self.got_end), 'unique GOT slot')

    def locations(self, tag, off):
        meta = self.obj[tag]['literals'][str(off)]
        return sorted(k for pos in self.occurrences(meta['name'].encode()) for k in self.slots[pos]
                      if self.mem(k+8,16).hex() == meta['tail'])

    def votes(self, a, offsets, group=None):
        copies = group if group is not None else self.peers(a)
        result = {k:one((self.refs(x)[k][1] for x in copies), f'vote {a:x}+{k}') for k in offsets}
        self.notes['votes'][hex(a)] = dict(peers=list(map(hex,copies)),
                                           selected={str(k):hex(v) for k,v in result.items()})
        return result

    def symbols(self, *tags):
        symbols = defaultdict(set)
        for tag in tags:
            a = self.symbol(tag)
            for k, kind, add, sym in self.obj[tag]['fields']:
                target = self.edge(a,k)
                symbols[sym,kind].add(target-(add+4))
        return symbols

    def transferred(self, root, tag, witnesses):
        named = self.symbols(*witnesses)
        picked = {k: one(named[name,kind], 'symbol transfer')+add+4
                  for k,kind,add,name in self.obj[tag]['fields'] if (name,kind) in named}
        self.notes['transfers'][hex(root)] = dict(sources=witnesses, assigned={str(k):hex(v)
                                                for k,v in picked.items()})
        return picked

    def strings(self):
        # Conditioned on the two literal needles retained by the compiler.
        nexts, helpers = self.copies('next'), self.copies('simd')
        require((len(nexts),len(helpers)) == (4,11), 'search helper counts')
        calls = self.scan({CONTAINS,*helpers})
        outer = one((f for f,k in calls[CONTAINS] if self.calls(f).intersection(nexts)),
                    'split and contains caller')
        nxt = one(set(nexts) & self.calls(outer), 'shared next_match')
        require(len(calls[CONTAINS]) == 2 and self.uses(outer,b'--restart-style LoopParent')
                and any(self.uses(f,b'2>&1') for f,k in calls[CONTAINS]), 'two needles')
        simd = one((x for x in helpers if not calls[x] and not self.slots[x]), 'unused SIMD helper')
        require(all(len(calls[x]) == 6 for x in helpers if x != simd), 'SIMD use controls')
        twoway = self.edge(nxt,132)
        require(twoway == (simd+self.fd[simd]+15) & ~15 and self.fd[twoway] == 475,
                'same pattern unit')
        locs = self.locations('contains',1173)
        users = self.scan(set(locs),rip=True)
        base = one((q for q in locs if not users[q]), 'pattern.rs location')
        require(len(locs) == 6 and all(any(a == b for a,k in users[q] for x in helpers
                    for b,r in calls[x]) for q in locs if q != base), 'Location sibling controls')
        got = self.slot(self.symbol('search'))
        panic = self.slot(self.symbol('bounds'))
        self.notes['strings'].update(next=hex(nxt), simd=hex(simd), location=hex(base),
            calls={hex(a):[[hex(x),k] for x,k in calls[a]] for a in [CONTAINS,*helpers]},
            uses={hex(q):[[hex(x),k] for x,k in users[q]] for q in locs})
        for a in nexts:
            if a != nxt:
                self.alt(CONTAINS,'other next '+hex(a), f251=a)
        sites = (625,731,819,884,1050,1158)
        for a in helpers:
            if a != simd:
                self.alt(CONTAINS,'other closure '+hex(a), **{'f'+str(k):a for k in sites})
        for q in locs:
            if q != base:
                self.alt(CONTAINS,'other location '+hex(q), f1173=q)
        return {140:self.imports['bcmp'],189:self.imports['bcmp'],235:got,251:nxt,1173:base,
                1182:panic} | dict.fromkeys(sites,simd)

    def flush(self):
        result = self.transferred(FLUSH,'guard',['guard_drop'])
        locations = self.locations('guard',69)
        require(len(locations) == 14 and result[69] in locations and
                result[53] == self.imports['memmove'] and
                result[77] == self.slot(self.symbol('index_fail')), 'guard matches libstd')
        for q in locations:
            if q != result[69]:
                self.alt(FLUSH,'other slice location '+hex(q),f69=q)
        self.alt(FLUSH,'memcpy',f53=self.imports['memcpy'])
        return result

    def printing(self):
        init, eprint = self.symbol('init'), self.symbol('eprint')
        out = self.transferred(PRINT,'print',['init','cleanup','eprint'])
        require(set(out) == {37,47,58,126,145,156,163,173,187,195,201} and
                out[47] == out[58]+56, 'stdout shared static and stderr calls')
        init_name = next(f[3] for f in self.obj['print']['fields'] if f[0]==105)
        require(init_name in self.obj['init']['names'], 'stdout initializer name')
        out[105] = init
        words = self.occurrences(bytes.fromhex(self.obj['print']['literals']['20']['raw']))
        out[20] = one((x for x in words if x+6 == self.edge(eprint,20)),'stdout beside stderr')
        require(self.locations('print',163)==[out[163]], 'stdio panic location')
        for q in words:
            if q != out[20]:
                self.alt(PRINT,'other stdout literal '+hex(q),f20=q)
        # libstd references either the standard output or standard error
        # Write adapter. Keep the mismatching compiler extent visible.
        slot = self.edge(eprint,76)
        err = self.rel[slot]
        group = self.analogs(err)
        target = one((a for a in group if a != err),'stdout counterpart')
        require(self.fd[target] == 442 and not self.copies('write_fmt'),'write adapter shape')
        diff = [k for k,v in self.refs(err).items() if v != self.refs(target)[k]]
        require(diff == [174] and self.edge(err,174)+48 == self.edge(target,174),
                'output table pair')
        adapter = self.obj['write_fmt']
        # The first two fields use the TLS GD sequence. Compare symbol
        # transfers in the aligned suffix only. No adapter bytes credited.
        checked = []
        for k,kind,add,name in adapter['fields']:
            if k < 86:
                continue
            if name in ('_Unwind_Resume',) or name.endswith(('error5ErrorEBM_','4core3fmt5write',
                    '9panicking9panic_fmt','panic_in_cleanup')):
                checked.append(k-15)
        require(checked == [190,229,340,397,415,432,438] and
                [self.refs(target)[k][1] for k in checked] == [self.slot(self.symbol('fmt')),
                out[187],out[173],out[195],out[187],out[195],out[201]], 'adapter common calls')
        out[86] = self.slot(target)
        self.alt(PRINT,'stderr adapter',f86=slot)
        self.alt(PRINT,'cleanup rather than initialization',f105=self.symbol('cleanup'))
        self.notes['printing'].update(candidates=list(map(hex,group)),shared=checked,
                                      compiler_extent=len(adapter['raw'])//2, observed_peer=self.fd[err])
        return out
    def display(self):
        caller = 0x5c3ee30
        require(self.edge(caller,242) == DISPLAY and
                self.literal(self.edge(caller,261), b'\x21string found to be invalid utf8: \xc0\0'),
                'rmp-serde UTF-8 arm')
        out = self.transferred(DISPLAY,'display',['utf8','boundary'])
        require(set(out) == {34,51,81,98,128}, 'formatter target symbols')
        for k,related in ((70,65),(117,96)):
            word = bytes.fromhex(self.obj['display']['literals'][str(k)]['raw'])
            out[k] = one(self.occurrences(word), 'UTF-8 literal')
            require(out[k] == self.edge(self.symbol('utf8'),related), 'same UTF-8 data')
        require(out[34] == self.slot(self.symbol('u8')) and out[81] == out[128]
                == self.slot(self.symbol('fmt')), 'formatter GOT')
        method = self.symbol('usize')
        routed = {x for x in self.slots[method] if self.got <= x < self.got_end}
        other = self.edge(self.symbol('utf8'),47)
        require(out[51] == out[98] == self.edge(self.symbol('boundary'),190) and
                other != out[51] and routed == {other,out[51]}, 'usize and u64 GOT alias')
        self.notes['display'].update(shared_body=hex(method), usize=hex(out[51]), u64=hex(other))
        self.alt(DISPLAY,'wrong symbol, same resolved body', f51=other, f98=other)
        self.alt(DISPLAY,'interchange messages', f70=out[117], f117=out[70])
        return out

    def mime(self):
        # PCMPEQB after unsigned min(25, x - 65) sets the ASCII A-Z mask.
        peers = self.peers(MIME)
        require(len(peers) == 1,'MIME control')
        result = self.votes(MIME,[32,40,48])
        for k,n in ((32,191),(40,25),(48,32)):
            hits = self.occurrences(bytes([n])*16,16)
            require(result[k] in hits, 'ASCII vector')
            for h in hits:
                if h != result[k]:
                    self.alt(MIME, 'other vector '+hex(h), **{'f'+str(k):h})
        self.alt(MIME,'wrong lane roles', f32=result[40],f40=result[32])
        return result

    def debug(self):
        # A 519-byte map adapter and exactly one complete counterpart carry
        # the Debug slot at +257. Its neighbor does the same job on &BookOrderKey.
        slots = self.slots[DEBUG]
        table = one(slots,'Debug method table')-24
        pair = self.analogs(0x2e36960)
        require(len(pair)==2 and self.edge(pair[0],257)==table and
                self.mem(table,24) == bytes(8)+bytes.fromhex('0800000000000000')*2,
                'Debug table layout')
        other = self.edge(pair[1],257)
        peer = self.rel[other+24]
        require(peer in self.peers(DEBUG) and self.mem(other,24)==self.mem(table,24),
                'map adapter transfer')
        for a,b in zip(pair, (table,other)):
            require(self.edge(a,257)==b and self.rel[b+24] in (DEBUG,peer),'table +24')
        variants = self.analogs(0x241f9e0)
        require(len(variants)==2,'parallel reference formatters')
        def rels(x):
            return {k-3:dest for k,(op,dest) in self.refs(x).items()}
        origin = {k:v for k,(op,v) in self.refs(peer).items()}
        anchor = one((q for q in variants if rels(q)==origin), 'matching reference formatter')
        sibling = one(set(variants)-{anchor}, 'other reference formatter')
        require(anchor in range(peer-0x1000,peer+0x1000) and abs(sibling-DEBUG)<0x1000 and
                self.uses(anchor,b'BookOrderKey') and self.uses(sibling,b'BookOrderKey'),
                'BookOrderKey names')
        out = rels(sibling)
        require(out[113] == out[226] and self.fd[out[113]]==421 and
                self.same((0x241ed40,113),(0x241ed40,226))==out[113]
                and origin[113] in self.analogs(out[113]), 'matching u64 formatter')
        controls = self.votes(DEBUG,[85,140,206,251,274])
        require(all(out[k]==v for k,v in controls.items()), 'Debug punctuation and writer')
        for q in self.peers(DEBUG):
            self.alt(DEBUG,'other tuple '+hex(q),f38=self.edge(q,38),
                     f113=self.edge(q,113), f226=self.edge(q,226))
        self.notes['debug'].update(map_adapters=list(map(hex,pair)), tables=list(map(hex,[table,other])),
                                   peers=list(map(hex,variants)), corresponding=hex(peer))
        return out
    def location(self, pos):
        fn = self.rel[pos]
        n, line, col = unpack_from('<QII', self.mem(pos+8,16))
        require(0 < n < 512 and self.ro <= fn < self.ro+len(self.content)-n, 'source path bounds')
        return self.content[fn-self.ro:fn-self.ro+n],line,col

    def header(self):
        # Both external producers pass a Vec<u8> erased as BufMut, then
        # call the same encoder and the same separate hash routine.
        writers = (0x2a92a50,0x2b7b580)
        table = self.same((writers[0],52),(writers[1],51))
        call = self.same((writers[0],63),(writers[1],62))
        standalone = self.rel[self.same((writers[0],84),(writers[1],83))]
        free = self.same((writers[0],107),(writers[0],165),(writers[1],106),(writers[1],168))
        unwind = self.same((writers[0],173),(writers[1],176))
        enc = self.rel[call]
        length = self.edge(enc,24)
        require(self.fd[enc]==1380 and self.fd[length]==860,'Header encoder sizes')
        lines = []
        for k in range(720,851,13):
            path,line,col = self.location(self.edge(length,k))
            require(path.endswith(b'/alloy-consensus/src/block/header.rs'), 'Header source unit')
            lines.append(line)
        require(lines == [296,297,298,302,307,312,317,321,325,329,333] and
                self.edge(length,850)+24==table, 'Header checks precede BufMut table')
        methods = [self.fd[self.rel[table+k]] for k in (0,24,32,40)]
        require(methods == [21,15,82,18] and self.mem(table+8,16)==(24).to_bytes(8,'little')+
                (8).to_bytes(8,'little'), 'vector writer shape')
        tables = [k for k,v in self.rel.items() if self.fd.get(v)==21 and
                  self.info['address']<=k<self.info['address']+self.info['size']-48 and
                  self.mem(k+8,16)==self.mem(table+8,16) and
                  [self.fd.get(self.rel.get(k+x)) for x in (24,32,40)]==methods[1:]]
        require(len(tables)==14,'other vector writers')
        for x in tables:
            if x!=table:
                self.alt(HEADER,'different vector writer '+hex(x), f50=x)
        # Three separately emitted instances agree on the unchanged library
        # references. Check the later two calls in the standalone digest too.
        x,y,z = 0x14326a0,0x1435bd0,0x143d110
        absorb = self.same((x,249),(x,416),(y,134),(y,297),(z,145),(z,310))
        finish = self.same((x,438),(y,319),(z,332))
        require(absorb!=finish and {absorb,finish}.issubset(v for op,v in
                self.refs(standalone).values() if op=='call'), 'standalone hash calls')
        site = self.same((x,307),(y,192),(z,203))
        require(self.location(site)[0].endswith(b'/keccak-asm/src/state.rs') and
                self.location(site)[1:]==(113,40), 'library panic Location')
        panic = self.same((x,313),(y,198),(z,209))
        copy = self.same((x,283),(y,168),(z,179))
        clear = self.same((x,372),(y,255),(z,268))
        require(copy==self.imports['memcpy'] and clear==self.imports['memset']
                and free==self.same((x,461),(x,519),(z,351),(z,393))
                and unwind==self.same((x,527),(z,401)), 'heap and unwind calls')
        self.alt(HEADER,'swapped library roles',f369=finish,f391=absorb)
        self.alt(HEADER,'other encoder',f64=self.edge(x,111))
        self.notes['header'].update(encoder=hex(enc), length=hex(length), lines=lines,
                                     standalone=hex(standalone), tables=list(map(hex,tables)))
        return {50:table,64:call,202:absorb,236:copy,260:site,266:panic,325:clear,
                369:absorb,391:finish,414:free,458:free,466:unwind}

    def bin_writer(self):
        # write_bin_len for a Vec<u8> emits Bin8, Bin16 and Bin32. Classify
        # candidates by all three markers, both thresholds, and return tag.
        offsets = ((16,256),(44,196),(79,65536),(85,198),(130,65536),(170,197),(203,198),(208,2))
        candidates = []
        for g in self.bylen[410]:
            ins = {i.address-g:i for i in self.md.disasm(self.raw(g),g)}
            if all(k in ins and any(op.type==cs.CS_OP_IMM and op.imm==v
                   for op in ins[k].operands) for k,v in offsets):
                candidates.append(g)
        target = one(candidates,'binary length writer')
        marker = self.same((target,110),(0x4199c50,54),(0x4199bd0,34),(0x41c6110,289))
        self.imm(marker,5,-192)
        self.imm(marker,11,32)
        self.notes['serial'].update(marker=hex(marker), candidates=len(self.bylen[410]),
                                    writer=hex(target))
        return target

    def vectors(self):
        target = self.bin_writer()
        source = self.edge(0x3916360,158)
        require(self.edge(0x3916360,241)==SERIAL and source==0x41c6110 and
                self.edge(0x3d4a1f0,80)==CONCAT,'Storage vector callers')
        self.imm(0x3d4a1f0,74,2)
        more = self.same(*[(target,k) for k in (244,283,323,356,393)],
                         *[(source,k) for k in (1052,1113,1149,1185,1221,1257)],
                         (0x4199c50,228),(0x4199bd0,103))
        grow = self.same(*[(source,k) for k in (183,446,617,769,900,976)],
                         (more,96),(0x4199c50,148))
        copy = self.edge(source,812)
        require(copy==self.imports['memcpy'] and self.fd[more]==142 and self.fd[grow]==233,
                'Vec growth and copy')
        reserve, finish = set(self.analogs(more)),set(self.analogs(grow))
        parents = self.direct
        witnesses = {}
        for a in [target,SERIAL,CONCAT]:
            users = sorted({x for x,k in parents[a]})
            uses = {x:sorted(self.calls(x) & (reserve|finish)) for x in users}
            votes = set().union(*uses.values())
            require(votes & reserve == {more} and votes & finish <= {grow},'caller reserve specialization')
            witnesses[hex(a)] = {hex(x):list(map(hex,v)) for x,v in uses.items() if v}
        require(len(witnesses[hex(target)])==8 and len(parents[target])==8, 'binary length family')
        for g in self.peers(CONCAT):
            users = {x for x,k in parents[g]}
            candidates = {q for x in users for z in self.calls(x) if self.fd[z]<2500
                          for q in self.calls(z) if q in reserve}
            require(candidates == {self.edge(g,248)}, 'sibling reserve control')
        self.notes['serial'].update(witnesses=witnesses, reserve=hex(more), grow=hex(grow))
        concat = self.votes(CONCAT,(77,174,284,345,359,385,393))
        require(concat[284] == copy,'same memcpy')
        site = self.edge(self.peers(CONCAT)[0],339)
        locs = sorted(q for q in self.slots[self.rel[site]] if self.mem(q+8,16)==self.mem(site+8,16))
        require(len(locs)==27 and self.location(site)[0].endswith(b'/core/src/iter/traits/accum.rs')
                and self.location(site)[1:] == (204,1),'summation locations')
        hits = self.scan(set(locs),rip=True)
        here = one((v for v in locs if not hits[v] and not self.slots[v]),'unused sum Location')
        require(all((g,339) in hits[self.refs(g)[339][1]] for g in self.peers(CONCAT)),
                'sibling summation sites')
        self.notes['concat'].update(users={hex(q):[[hex(x),k] for x,k in hits[q]] for q in locs})
        for q in locs:
            if q!=here:
                self.alt(CONCAT,'another summation '+hex(q),f339=q)
        for q in sorted(reserve-{more}):
            self.alt(CONCAT,'another reserve '+hex(q),f248=q)
            self.alt(SERIAL,'another reserve '+hex(q),f317=q)
        for q in sorted(finish-{grow}):
            self.alt(SERIAL,'another grow '+hex(q),f169=q)
        self.alt(SERIAL,'wrong length encoder',f45=source)
        self.alt(SERIAL,'direct marker',f45=self.edge(target,110))
        return {SERIAL:{45:target,169:grow,254:copy,317:more}, CONCAT:concat|{248:more,339:here}}
    def same_tagless(self, a):
        # These controls differ at the low byte of the result tag in
        # movabs alone, in addition to RELA fields. No body is modified.
        n = 67 if a==BUF else 47
        b = bytes.fromhex(self.compiled[a]['raw'])
        offsets = [k for k,*_ in self.compiled[a]['fields']]
        controls = []
        for val in (1,54):
            require(b[n-2:n+8] == b'\x48\xb8'+(2**63+2).to_bytes(8,'little'), 'visitor tag')
            template = b[:n]+bytes([val])+b[n+1:]
            controls += self.grouped(template,offsets)
        require(len(controls) == 81, 'visitor cohort')
        return sorted(controls)

    def visit(self, group, family, calling, table):
        out = {}
        for a,co in group.items():
            key = 41 if a==BUF else 21
            slot = 57 if a==BUF else 37
            votes = self.votes(a,(57,93,128,136) if a==BUF else (37,92,98),co)
            methods = defaultdict(list)
            tabs = []
            require(self.direct[a] == [(calling,{SOME:302,TUPLE:264,BUF:2996}[a])],
                    'single snapshot parent')
            for q in co:
                (caller,k), = self.direct[q]
                observed = {v for _,v in self.refs(caller).values()}
                v = self.refs(q)[key][1]
                require(v in observed and votes[slot] in observed,'visitor pair controls')
                tabs.append(v)
                vec = one(observed & family,'associated vector')
                if a!=BUF:
                    leaf = self.same((q,62),(q,84))
                else:
                    leaf = votes[93]
                methods[vec,leaf].append(q)
            require(len(set(tabs))==81 and table not in tabs and
                    sorted(map(len,methods.values()))==[20,61], 'visitor family counts')
            primary = one(family & self.calls(calling),'snapshot vector')
            chosen = one((leaf for vec,leaf in methods if vec==primary), 'snapshot child')
            require(votes[slot] == self.same((calling,85),(calling,3584)),
                    'snapshot invalid type')
            if a!=BUF:
                votes.update({62:chosen,84:chosen})
                for vec,leaf in methods:
                    if vec!=primary:
                        self.alt(a,'other content family',f62=leaf,f84=leaf)
            out[a] = votes | {key:table}
            for tab in tabs:
                self.alt(a,'other expectation '+hex(tab),**{'f'+str(key):tab})
            frames = [frame(self.t,q) for q in co]
            require(all(x==frames[0] for x in frames),'tag controls have same unwind')
            self.notes['visitors'][hex(a)] = dict(frame=frames[0], controls=[
                dict(vector=hex(vec), leaf=hex(leaf), count=len(samples), example=hex(samples[0]))
                for (vec,leaf),samples in sorted(methods.items())])
        return out

    def iterators(self, calling, family):
        out = self.votes(INTO,(96,126,186,194,200))
        primary = one(self.calls(calling) & family, 'co-used vector')
        pairs = set(self.analogs(self.refs(self.peers(INTO)[0])[157][1]))
        votes = {}
        for a in [INTO,*self.peers(INTO)]:
            evidence = Counter(vec for q,k in self.direct[a] for vec in self.calls(q) & family)
            vec = one(evidence,'pair and single vector correlation')
            inner = self.same((vec,46),(vec,125))
            pair = one((x for x in pairs if all(self.refs(x)[k][1]==inner for k in (8,27,42))),
                       'unique pair drop')
            if a==INTO:
                require(vec==primary,'snapshot vector agreement')
                out.update({48:inner,61:inner,118:inner,157:pair})
                for q in sorted(pairs-{pair}):
                    wrong = self.refs(q)[8][1]
                    self.alt(INTO,'other pair '+hex(q),f48=wrong,f61=wrong,f118=wrong,f157=q)
            else:
                require(self.same((a,48),(a,61),(a,118))==inner and self.edge(a,157)==pair,
                        'disjoint iterator controls')
            votes[hex(a)] = dict(calls=len(self.direct[a]), pair=hex(pair),vector=hex(vec),
                                 shared=evidence[vec],inner=hex(inner))
        self.notes['iterators']=votes
        return out

    def maps(self, calling):
        peer = one(self.peers(MAP),'map end peer')
        drops = set(self.analogs(self.edge(peer,87)))
        lengths = set(self.analogs(self.edge(peer,71)))
        iters = set(self.peers(INTO))|{INTO}
        location = self.edge(peer,116)
        require(self.edge(peer,58)==location+24 and self.location(location)[0].endswith(
                b'/serde/src/private/de.rs') and self.location(location)[1:]==(1630,21) and
                self.location(location+56)[1:]==(1641,21),'map end locations')
        related = sorted(q for q in self.slots[self.rel[location]]
                         if self.mem(q+8,16)==self.mem(location+8,16))
        require(len(related)==3 and all(self.mem(q+24,24)==self.mem(location+24,24)
                and self.rel[q+48]==self.rel[location+48] and
                self.location(q+56)[1:]==(1641,21) for q in related), 'three map copies')
        result = self.votes(MAP,(122,148,154))
        for a in (MAP,peer):
            parents = sorted({f for f,k in self.direct[a]})
            counters = [Counter() for i in range(3)]
            for f in parents:
                ev = {v for op,v in self.refs(f).values() if op=='call'}
                for ctr,family in zip(counters,[drops,lengths,iters]):
                    ctr.update(family & ev)
            chosen = [one((v for v,n in ctr.items() if n>=len(parents)-1),'shared map roles')
                      for ctr in counters]
            drop,err,it = chosen
            if a==peer:
                require(self.same((peer,87),(peer,140))==drop and self.edge(peer,71)==err
                        and self.edge(peer,25)==it, 'map control linkage')
            else:
                require(calling in parents and self.same((calling,2303),(calling,2365),
                        (calling,4364),(calling,4472),(calling,4482))==drop and
                        self.same((calling,223),(calling,2416),(calling,3773))==err and
                        self.edge(calling,2276)==it==INTO, 'snapshot map agreement')
                loc = self.edge(calling,4184)-56
                require(loc in related and self.edge(calling,3760)==loc+104,
                        'contiguous map and sequence metadata')
                result.update({25:it,58:loc+24,71:err,87:drop,116:loc,140:drop})
                for other in related:
                    if other!=loc:
                        self.alt(a,'other record '+hex(other),f58=other+24,f116=other)
                for q in sorted(drops-{drop}):
                    self.alt(a,'other content '+hex(q),f87=q,f140=q)
                for q in sorted(lengths-{err}):
                    self.alt(a,'other invalid length '+hex(q),f71=q)
                for q in sorted(iters-{it}):
                    self.alt(a,'other iterator '+hex(q),f25=q)
            self.notes['maps'][hex(a)] = dict(parents=len(parents), coverage=[
                {hex(k):v for k,v in sorted(ctr.items())} for ctr in counters])
        return result

    def run(self):
        self.setup()
        group = {x:self.same_tagless(x) for x in (SOME,TUPLE,BUF)}
        family = set(self.analogs(0x282a5e0))
        self.direct = self.scan({SERIAL,self.bin_writer(),CONCAT,*self.peers(CONCAT),MAP,
                                 *self.peers(MAP),INTO,*self.peers(INTO),*group,
                                 *(x for cohort in group.values() for x in cohort)})
        calling = 0x1fba100
        table = self.same((calling,69),(calling,3568))
        msg = self.edge(self.rel[table+24],14)
        require(self.literal(msg,b'struct variant FileSnapshotRequest::L4Snapshots')
                and self.slots[self.rel[table+24]]==[table+24],'snapshot expectation')
        self.notes['snapshot'] = dict(parent=hex(calling),table=hex(table),method=hex(self.rel[table+24]))
        proposals = {CONTAINS:self.strings(),FLUSH:self.flush(),PRINT:self.printing(),
                     DISPLAY:self.display(),HEADER:self.header(),DEBUG:self.debug(),MIME:self.mime(),
                     **self.vectors(),**self.visit(group,family,calling,table),
                     INTO:self.iterators(calling,family),MAP:self.maps(calling)}
        require(set(proposals)==set(ROOTS),'scope')
        bodies = {}
        for a in ROOTS:
            row = self.compiled[a]
            code, assignments = place(row,a,proposals[a])
            for k,kind,add in row['fields']:
                x = proposals[a][k]
                if kind == 9:
                    require(self.got<=x<self.got_end and (x in self.rel or x in self.imports.values()),
                            'known GOT referent')
                if kind == 4:
                    require(x in self.fd or x==INTO or x==proposals[PRINT][195], 'known call')
            self.notes['placements'][hex(a)]=dict(assigned=assignments, sha256=sha(code))
            bodies[a]=code
        self.notes['alternatives']=self.alternatives
        return bodies,self.notes
