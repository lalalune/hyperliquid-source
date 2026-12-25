#!/usr/bin/env python3
"""Compute only the open operands. The 48 code ranges and all their FDEs are unreadable."""
from bisect import bisect_right
from collections import defaultdict
from functools import lru_cache
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'RE-009-i3910-props-link'))
import image as elf
from image import DIGEST, at_target, check, one, sha, word, instructions

INPUTS = 'd42da7a21a75ba5e80826c9985fc7ed47f0c4145561c9e2954ffe473b81a4cdc'
OBJECTS = 'f1c8a590052865db4932b6d6abaf9bf57bf69869c29a72fb37887bff5e77288f'
SUPPORT = 'cd91663929054921e3ae76bae35597467c21d36fcda97e84b7adcf38ab520023'
READER = '8244d122795f61a86fed54340483522682a7ebbabe524fc682f333c07907798b'
PREDICATE = 'cd29d8819cd5bbf16768505c3315309c13cc506eb038de48ca395b191f3e7f45'
RUST = b'/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/'


def read(path, pin):
    b = Path(path).read_bytes()
    check(sha(b) == pin, 'hash mismatch ' + str(path))
    return b


def dump(row):
    return (json.dumps(row, indent=2, sort_keys=True)+'\n').encode()


def single(rows, why):
    vals = sorted(set(rows))
    check(len(vals) == 1, why+' candidates '+str(vals[:10]))
    return vals[0]


def site(obj, off):
    return one(f for f in obj['fields'] if f['offset'] == off)


def blank(raw, offsets):
    buf = bytearray(raw)
    for pos in offsets:
        buf[pos:pos+4] = bytes(4)
    return bytes(buf)


class Plan:
    def __init__(self, initial=False, compiler=None):
        self.initial=initial
        read(elf.__file__, READER)
        inputs = json.loads(read(HERE/'inputs.json', INPUTS))
        self.rows = {int(v,16):r for v,r in inputs['functions'].items()}
        graph = json.loads(read(HERE/'objects.json', OBJECTS))
        if compiler is not None:
            fresh = json.loads(compiler.read_bytes())
            check(set(fresh)==set(graph),'fresh compiler inventory')
            graph = fresh
        self.graph = {int(v,16):r for v,r in graph.items()}
        self.pin = json.loads(read(HERE/'support.json', SUPPORT))
        self.baseline = read(HERE/'baseline.bin', inputs['baseline_sha256'])
        elf.GROUP = tuple(sorted(self.rows))
        self.img = elf.Outside()
        self.fields, self.notes, self.choices = {}, {}, {}
        self.watch = set(self.rows)
        self.sources = {}
        for v, r in self.rows.items():
            start = r['input_offset']
            b = self.baseline[start:start+r['length']]
            check(sha(b) == r['source']['body_sha256'], 'baseline body')
            self.sources[v] = b
            if v in self.graph:
                x = self.root(v)
                check(bytes.fromhex(x['raw']) == blank(b, r['compiler_fields']), 'compiler body')
                check([e['offset'] for e in x['fields']] == r['compiler_fields'], 'field set')
                for f in r['fields']:
                    c = site(x, f['offset'])
                    check(f['kind'] == c['kind'] and c['addend'] == -4, 'compiler RELA')
        self.got = {k:self.img.dyn[k] for k in self.img.got if k in self.img.dyn}

    def root(self, va):
        g = self.graph[va]
        return g['sections'][g['root']]

    def child(self, va, *offsets):
        p = self.root(va)
        for off in offsets:
            p = self.graph[va]['sections'][site(p, off)['child']]
        return p

    def matches(self, row):
        return self.img.matches(bytes.fromhex(row['raw']), [f['offset'] for f in row['fields']])

    def copies(self, va):
        return self.img.matches(blank(self.sources[va], self.rows[va]['compiler_fields']),
                                self.rows[va]['compiler_fields'])

    def record(self, label, choices):
        self.choices[label] = sorted(choices)
        self.watch.update(choices)
        return choices

    def slot(self, va):
        return single((k for k,v in self.got.items() if v == va), 'unique GOT '+hex(va))

    def field(self, va, offset, to, basis):
        r = self.rows[va]
        check(self.sources[va][offset:offset+4] == bytes(4), 'requires zero compiler field')
        check((va,offset) not in self.fields and to>0, 'duplicate or absent prediction')
        f = site(r, offset)
        self.fields[va,offset] = dict(offset=offset, kind=f['kind'], width=4, addend=-4,
                                      destination=to, basis=basis)

    @lru_cache(None)
    def edges(self, va):
        fields = {}
        for i in self.img.code(va):
            if (i.size == 5 and i.bytes[0] in (232,233)) or (
                    'rip' in i.op_str and i.mnemonic in ('lea','call','jmp','mov')):
                to = at_target(i.bytes, i.address, i.size-4)
                if not va <= to < va+self.img.sizes[va]:
                    fields[i.address+i.size-va-4] = to
        return fields

    def direct(self, va):
        return [to for to in self.edges(va).values() if to in self.img.starts]

    def call(self, pc):
        parent = self.img.ordered[bisect_right(self.img.ordered,pc)-1]
        check(self.img.at(pc,1) == b'\xe8', 'expected call')
        return self.edges(parent)[pc+1-parent]

    def unused(self, label):
        return single((v for v in self.choices[label] if not self.refs[v]), 'unused '+label)

    def location(self, path, line, col):
        return self.img.locations(RUST + path.encode(), line, col)

    def collect(self):
        self.record('accum', self.location('core/src/iter/traits/accum.rs',204,1))
        self.record('split', self.location('core/src/str/pattern.rs',521,55))
        for key, v, off in [('lazy',0x14c5370,11), ('trim',0x1541040,0x83),
                            ('cow',0x1541040,0x2be), ('reserve',0x1541040,0x1c4),
                            ('shlex_reserve',0x5c67050,0x368), ('mapper_error',0x150bad0,0xae),
                            ('dir',0x150bad0,0x22c), ('rows',0x153f900,0x347),
                            ('pair_bulk',0x1539ce0,0xaf), ('pair_iter_drop',0x1539ce0,0xeb),
                            ('str_cleanup',0x15b58c0,0x106), ('rmp_detail',0x5c3f000,0x46),
                            ('rmp_str',0x5c3f000,0x9f), ('arc',0x3932230,0x72),
                            ('guard',0x3932230,0xc4)]:
            self.record(key,self.matches(self.child(v,off)))
        for key, va in [('msg',0x4303220),('schedule',0x15eae30),('listing',0x15b58c0)]:
            self.record(key,self.copies(va))
        self.vtables = {}
        dyn = self.img.dyn
        for k, value in dyn.items():
            # Display trait followed by Error with an upcast back to Display.
            if dyn.get(k+40) != k-32 or dyn.get(k-32) != value:
                continue
            if not all(k+i in dyn for i in range(24,88,8)):
                continue
            size, align = struct.unpack('<QQ',self.img.at(k+8,16,'.data.rel.ro'))
            if align in (1,2,4,8,16):
                self.vtables[k] = (size,align)
        self.watch.update(self.vtables)
        self.refs = self.img.incoming(self.watch)

    def common(self):
        for va,r in self.rows.items():
            for f in r['fields']:
                s = f['symbol']
                if s == 'sdallocx':
                    s = '_rjem_sdallocx'
                if f['kind']==4 and s == '_Unwind_Resume':
                    self.field(va,f['offset'],self.img.plt[s],'PLT jump slot for '+s)
                if f['kind'] != 9 or s not in self.pin['witnesses']:
                    continue
                w = self.pin['witnesses'][s]
                where = w['witness_start']
                check(where not in self.rows, 'witness intersects subjects')
                if 'sha256' in w:
                    check(sha(self.img.at(where,w['end']-where)) == w['sha256'], 'sysroot witness')
                self.field(va,f['offset'],self.slot(where),'unique ELF RELATIVE slot for '+s)

    def rayon(self):
        rows,scans = self.pin['rayon'], self.pin['scans']
        trace = {}
        for lane, pc in [('account',0x3c27fdf), ('contract',0x3c2859f), ('slot',0x3c282bf)]:
            check(self.img.at(pc-11,5) == b'\xba'+struct.pack('<I',1_000_000), 'constructor count')
            scan = self.call(pc)
            src, fold, entry = (scans[lane+s] for s in ('','_fold','_extend'))
            def check_outer(loc, x):
                body = self.img.at(loc,self.img.sizes[loc])
                check(blank(body,[f[0] for f in x['fields']]) == bytes.fromhex(x['raw']), 'outer shape')
            check_outer(scan,src)
            offsets = [o for o,s,k,a in src['fields'] if s.removeprefix('.text.') == fold['symbol']
                       and (k,a) == (4,-4)]
            check(len(offsets) == 2, 'expected full and tail calls')
            f = single((self.edges(scan)[o] for o in offsets), 'one fold')
            check_outer(f,fold)
            off = one(o for o,s,k,a in fold['fields'] if s==entry['symbol'] and (k,a)==(4,-4))
            va = self.edges(f)[off]
            ext = rows[lane]['extend']
            check(entry['raw'] == ext['raw'] and self.root_shape(va)==bytes.fromhex(ext['raw']),
                  'two dispatcher compilers')
            bridge = one(self.matches(rows[lane]['bridge']))
            consumer = one(self.matches(rows[lane]['consume']))
            j = one(e['offset'] for e in rows[lane]['bridge']['fields'] if e['role']=='consume')
            check(self.edges(bridge)[j] == consumer, 'bridge consumer corroboration')
            link = one(e['offset'] for e in ext['fields'] if e['role']=='bridge')
            self.field(va,link,bridge,'constructor, both scanner calls, fold and distinct bridge/consumer')
            trace[lane] = [pc,scan,offsets,f,off,va,bridge,consumer]
        check(len({x[5] for x in trace.values()}) == 3, 'distinct dispatchers')
        self.notes['dispatcher_callers'] = trace

    def root_shape(self,va):
        return blank(self.sources[va],self.rows[va]['compiler_fields'])

    def checkpoint(self):
        grow = 0x43bd320
        order = self.img.ordered
        pos = order.index(grow)
        nearby = [order[pos-1], order[pos+1]]
        finish = one(set(self.img.matches(bytes.fromhex(self.pin['grow']['raw']),
                                          self.pin['grow']['fields'])).intersection(
            *(set(self.direct(a)) for a in nearby)))
        self.field(grow,53,finish,'both adjacent grow wrappers call the same compiler finish_grow')
        # Two codegen variants. The only registered sibling for the same
        # compiler pair is the longer release_row, with no outside copies.
        vec = single(self.direct(0x3d55e60),'drop loop')
        release = one(v for v,r in self.rows.items() if v!=vec and
                      r['compiler_path']==self.rows[vec]['compiler_path'])
        check(not self.copies(release), 'ambiguous row cleanup shape')
        check(self.direct(0x3d55e60)==[vec] and 'release_row' in site(self.rows[vec],141)['symbol'],
              'slot teardown chain')
        check(not self.refs[release] and len(self.root_shape(release))==56, 'row cleanup candidate')
        self.field(vec,141,release,'sole release_row compiler model in the indexed cleanup pair')
        concat = 0x3d9e820
        group = [q[5] for q in self.notes['dispatcher_callers'].values()]
        outside = [a for a in self.img.ordered if min(group)<=a<=concat and a in self.img.sizes]
        shared = [(v, set(self.edges(v).values())) for v in outside]
        shared = [(v, e) for v,e in shared if e.intersection(self.choices['accum']) and
                  e.intersection(self.choices['reserve'])]
        check(len(shared)>=3, 'shared collection family')
        self.notes['concat_siblings'] = [v for v,_ in shared]
        for o,key in [(247,'reserve'),(348,'accum')]:
            dst = single((v for a,e in shared for v in e.intersection(self.choices[key])), key)
            self.field(concat,o,dst,'shared local collection family '+key)
        self.field(0x44e56d0,475,self.unused('split'),'unique unreferenced core pattern.rs 521:55 Location')

    def restore(self):
        descriptor,tree = 0x44e4920,0x3932230
        check(self.edges(0x44681e0)[0x970]==descriptor, 'restore unwind edge')
        twin = one(v for v in self.copies(descriptor) if self.edges(v).get(36)==tree)
        check(self.child(descriptor,36)['raw'] == self.root(tree)['raw'], 'same map object')
        self.field(descriptor,36,self.edges(twin)[36],'disjoint descriptor with same compiler destructor')
        arc = self.slot(one(self.choices['arc']))
        guard = single((v for v in self.choices['guard'] if arc in self.edges(v).values()
                        and v in self.direct(0x38fe5f0)),
                       'map guard with directory Arc slot')
        # Disjoint EVM input cleanup, distinct from the database temporary.
        sibling = self.edges(0x38fe5f0)
        check(arc in sibling.values() and guard in sibling.values(), 'hub release caller')
        it = single(self.direct(guard), 'two guard iterations')
        check(list(sibling.values()).count(it)==2, 'hub iteration')
        for off in (98,135):
            self.field(tree,off,it,'same iterator in directory guard and disjoint input cleanup')
        self.field(tree,114,arc,'unique Arc drop_slow and directory cleanup')
        self.field(tree,196,guard,'same compiler guard and identical Arc slot as hub release')
        self.notes['descriptor'] = [twin,tree,it,arc,guard]

    def errors(self):
        # The same Display and Debug pair identifies sets of ErrorImpl tables.
        # Their non-hidden destructors must unanimously call the same LazyLock.
        dyn = self.img.dyn
        tables, lazy = self.vtables, set(self.choices['lazy'])
        matching, evidence = defaultdict(list), {}
        for k in tables:
            matching[dyn[k+24],dyn[k+32]].append(k)
        for v in self.rows:
            if not self.rows[v]["fields"] or self.root_shape(v) != self.root_shape(0x14c5370):
                continue
            siblings = {b for k in tables if dyn[k] == v
                        for b in matching[dyn[k+24],dyn[k+32]] if dyn[b] in self.img.sizes}
            calls = {dyn[b]: list(set(self.direct(dyn[b])) & lazy) for b in siblings}
            providers = {k:w[0] for k,w in calls.items() if len(w)==1}
            check(len(providers)>=2, 'insufficient destructor witnesses '+hex(v))
            lock = single(providers.values(), 'vtable family LazyLock')
            self.field(v,11,lock,'other destructors with the same Display and Debug methods')
            evidence[hex(v)] = dict(tables=sorted(siblings), callers=providers)
        self.notes['lazy_families'] = evidence

        # Two six-slot anyhow constructor tables are identified by the
        # reference and boxed accessor slots, both inside the withheld set.
        self.notes['error_constructors'] = {}
        for ref, box, ctor, factory, off in [(0x14cb630,0x14cb970,0x14cbe80,0x14cca10,21),
                                            (0x4302f70,0x4302ff0,0x4303220,0x43030c0,66)]:
            k = single((a-8 for a,v in dyn.items() if v==ref and dyn.get(a+8)==box),
                       'constructor table')
            el = self.child(ctor,8)
            check([f['offset'] for f in el['fields']] == list(range(0,48,8)), 'compiler table')
            for ix,role in ((8,ref),(16,box)):
                check(self.child(ctor,8,ix)['raw'] == self.root(role)['raw'], 'same accessor')
            check(self.child(factory,off)['raw']==self.root(ctor)['raw'], 'constructor edge')
            self.field(factory,off,ctor,'compiler child, anchored six-slot error table')
            self.field(ctor,8,k,'unique pair of accessors in the RELATIVE array')
            self.notes['error_constructors'][hex(ctor)] = [dyn[k+i] for i in range(0,48,8)]
            if ctor == 0x14cbe80:
                for index in (0,32):
                    check(dyn[k+index] in self.matches(self.child(ctor,8,index)), 'drop callback')
                lock = single((t for v in (dyn[k],dyn[k+32]) for t in self.direct(v) if t in lazy),
                              'object-drop and drop-front LazyLock')
                check(lock==self.fields[0x14c5370,11]['destination'], 'destructor family consistency')
                self.field(ctor,134,lock,'disjoint drop and drop_front callbacks')
                # The zero-sized variant needs no borrowed destructor.
                table = single((a-24 for a,b in dyn.items() if b==0x14ca700 and
                                dyn.get(a+8)==0x5c66f50 and dyn.get(a+16)==a-56),
                               'QuoteError methods')
                self.field(ref,7,table,'zero-sized borrowed Error table with both quote methods')
                boxed = single((a for a,sz in tables.items() if dyn[a]==0x14c5370 and
                                sz==(56,8) and not self.refs[a]), 'quote boxed')
                self.field(box,6,boxed,'unreferenced boxed Error table with compiler drop and size')
            else:
                check(dyn[k+24] == 0x4303060, 'downcast slot')
                dispatch = self.child(0x4303060,8)
                start = site(self.root(0x4303060),8)['position']
                data = bytes.fromhex(dispatch['raw'])[start:start+16]
                symbol = one(self.img.literal(data))
                self.field(0x4303060,8,symbol,'unique compiler TypeId vector')
                objects = [ref,0x4775a20,0x4ecdc50]
                self.notes['message_tables'] = {}
                for v in objects:
                    slot = single((a-8 for a,b in dyn.items() if b==v), 'object_ref slot')
                    if v != ref:
                        down = dyn[slot+24]
                        access = one(i for i in self.img.code(down) if 'rip' in i.op_str)
                        check(at_target(access.bytes,access.address,access.size-4)==symbol,
                              'outside downcast and message TypeId')
                    # The concrete borrowed and boxed tables form a contiguous group
                    # in the same RELRO run before their six-pointer descriptor.
                    candidates = sorted(a for a,size in tables.items() if size==(24,8) and
                                        not self.refs[a] and a<slot)
                    borrowed = candidates[-1]
                    check(slot-borrowed<4096, 'local 24-byte MessageError')
                    self.field(v,7,borrowed,'closest prior unused MessageError table, size 24')
                    if v == ref:
                        candidates = [a for a,size in tables.items() if size==(80,8) and
                                      borrowed<a<slot and not self.refs[a]]
                        boxed = one(candidates)
                        self.field(box,6,boxed,'unique unused local 80-byte ErrorImpl table')
                        drop = dyn[boxed]
                        check(self.child(ctor,149)['symbol'].split('17h')[0] ==
                              site(self.child(box,6),0)['symbol'].removeprefix('.text.').split('17h')[0],
                              'same drop symbol in boxed Error and landing pad')
                        self.field(ctor,149,drop,'same destructor in boxed vtable and construct cleanup')
                    else:
                        boxed = one(self.edges(dyn[slot+16]).values())
                    check(self.vtables[boxed]==(80,8) and borrowed<boxed<slot, 'box and ref locality')
                    self.notes['message_tables'][hex(v)] = [slot,borrowed,boxed]

    def quote(self):
        quote, display = 0x5c67050, 0x5c66f50
        # Reconstruct the entire local sequence, requiring an exact match.
        run = [(quote,1169),(display,14),(quote,1223),(quote,1003),(quote,1196)]
        seq = [bytes.fromhex(self.child(v,o)['raw']) for v,o in run]
        base = one(self.img.literal(b''.join(seq)))
        self.notes['quote_literals'] = [base, [len(b) for b in seq]]
        for (v,o),data in zip(run,seq):
            self.field(v,o,base,'unique ordered shlex literal block')
            base += len(data)
        for off in (1176,1203,1230):
            r = self.child(quote,off)
            _,count,line,col = struct.unpack('<QQII',bytes.fromhex(r['raw']))
            path = bytes.fromhex(self.child(quote,off,0)['raw'])[:count]
            tail = b'shlex-1.3.0/src/bytes.rs'
            check(path.endswith(tail),'source Location')
            prefix = b'/home/ubuntu/hl/code_Mainnet/z_vendor/'
            addr = one(self.img.locations(prefix+tail,line,col))
            self.field(quote,off,addr,'same shlex source, line and column with vendor path')
        reserve = self.unused('shlex_reserve')
        order = self.img.ordered
        check(order[order.index(quote)-1]==reserve, 'adjacent shlex reserve')
        for f in (872,909,936,973):
            self.field(quote,f,reserve,'unique unused reserve directly preceding shlex quote')
        collector, join = 0x1541040, 0x150d100
        check(self.child(collector,159)['raw']==self.root(quote)['raw'], 'quote symbol identity')
        for f in (159,370):
            self.field(collector,f,self.slot(quote),'same compiler quote function and unique GOT')
        # Same crate as the disjoint collector caller at the two outer entries.
        sibling = one(set(a for a,b in self.refs[join]) & set(a for a,b in self.refs[collector]))
        trim = single((a for a in self.choices['trim'] if 0x14c2a40<=a<0x15ed290),
                      'base crate str::trim_matches')
        for f in (131,342):
            self.field(collector,f,trim,'unique trim_matches compiler shape in base crate')
        self.field(collector,702,self.unused('cow'),'unused matching Vec<Cow> drop')
        self.field(join,495,self.unused('accum'),'unique unused core sum-overflow Location')
        self.notes['restore_words_caller'] = sibling

    def writer(self):
        v=0x5c3f000
        # Each signed jump table entry uses the table base, rather than its
        # individual location. Rust's RELA addend includes that index.
        table = self.child(v,35)
        data = self.img.parts['.rodata']
        base = self.img.base['.rodata']
        offsets = [f['addend']-f['offset'] for f in table['fields']]
        check(len(offsets)==5 and all(f['child']==self.graph[v]['root'] for f in table['fields']),
              'MessagePack jump table')
        where = single((base+i for i in range(0,len(data)-20,4)
                        if i+base+word(data,i)==v+offsets[0] and
                        all(i+base+word(data,i+4*j)==v+t for j,t in enumerate(offsets))),
                       'five-way switch backreferences')
        self.field(v,35,where,'all five compiler jump offsets with matching RELA addends')
        for off in (89,178,212,241):
            position = site(self.root(v),off)['position']
            raw = bytes.fromhex(self.child(v,off)['raw'])[position:].split(bytes(1))[0]
            self.field(v,off,one(self.img.literal(raw)),'unique compiled literal')
        detail = single((a for a in self.choices['rmp_detail'] if not self.refs[a] and
                         v-0x1000 < a < v and
                         self.img.ordered[self.img.ordered.index(a)-1] in self.choices['rmp_str']),
                        'adjacent Display pair within rmp_serde')
        text = self.img.ordered[self.img.ordered.index(detail)-1]
        check(text in self.choices['rmp_str'], 'two adjacent Display siblings')
        self.field(v,70,detail,'unused 25-byte Display sibling')
        self.field(v,159,text,'adjacent 19-byte Display sibling in compiler section order')

        v=0x46545c0
        owner = one(a for a,b in self.refs[v])
        numeric = single((to for to in self.direct(owner) if self.img.sizes.get(to)==258),
                         'numeric map entry sibling')
        e = self.edges(numeric)
        common = list(self.choices['reserve'])
        reserve = one(set(e.values()).intersection(common))
        # First call, panic format, panic Location and reserve also occur in
        # the following serializer. The two helpers share a JSON writer.
        neighbor = self.edges(self.img.ordered[self.img.ordered.index(v)+1])
        for off, to in [(12,e[18]),(99,e[157]),(106,e[164]),(141,reserve)]:
            check(to in neighbor.values(), 'serde sibling agreement')
            self.field(v,off,to,'numeric sibling and following map serializer')
        writers = [a for a in self.img.by_size[943] if list(self.edges(a).values()).count(reserve)==8]
        array = single((a for a in writers if next(iter(self.edges(a).values()))==e[123]),
                       'byte array initial memcpy')
        check(self.img.imports[e[123]]=='memcpy', 'numeric copy import')
        self.field(v,79,array,'unique 943-byte writer with memcpy first and eight common reserves')
        self.notes['serde']=[owner,numeric,writers]

    def listing(self):
        dproj, fproj, pairs = 0x15b58c0,0x15b59e0,0x15b5b00
        collect, mapper, bulk = 0x153f900,0x150bad0,0x1539ce0
        # The two outside callers differ at +0xa9 alone. Directory restore
        # and the two file users independently specify which call is which.
        def wrapper(call):
            ins = self.img.at(call,6)
            check(ins[:2]==b'\xff\x15','caller GOT instruction')
            return self.got[at_target(ins,call,2)]
        directory = wrapper(0x4468eae)
        files = single((wrapper(pc) for pc in [0x38c4205,0x38c5836]), 'file callers')
        a,b = self.edges(directory), self.edges(files)
        check((a[169], b[169])==(dproj, fproj) and a[71]==b[71]==pairs and
              {k:v for k,v in a.items() if k!=169}=={k:v for k,v in b.items() if k!=169},
              'directory and file wrappers')
        def selections(code):
            tests = [(ins.mnemonic,code[n+1].mnemonic) for n,ins in enumerate(code)
                     if ins.mnemonic in ('test','cmp') and ins.op_str=='byte ptr [rax + 0x18], 1']
            return tests[0] if len(tests)==2 and tests[0]==tests[1] else None
        projected = {v:selections(self.img.code(v)) for v in self.img.by_size[832]}
        proj = {}
        for va, br, op in [(dproj,'jne','test'),(fproj,'je','cmp')]:
            code = instructions(bytes.fromhex(self.child(va,67)['raw']),0)
            check(selections(code)==('test',br), 'compiler bool projections')
            # Rust booleans are 0 or 1. TEST 1/JZ and CMP 1/JNZ agree on both.
            keep = one(v for v,cond in projected.items() if cond==(op,'jne'))
            self.field(va,67,keep,'external directory/file callers and both bool predicates')
            proj[va] = keep
        check(self.edges(proj[dproj])==self.edges(proj[fproj]), 'matching projection edges')
        reserve = one(set(self.direct(proj[dproj])) & set(self.choices['reserve']))
        for va,off in [(collect,550),(0x1541040,452),(0x150d100,321),(0x150d100,473)]:
            self.field(va,off,reserve,'shared reserve in both outside directory projections')
        self.notes['pair_consumers'] = [directory,files,proj]
        siblings = self.choices['listing']
        check(len(siblings)==2, 'two outside set builders')
        for off in (134,222,244,262):
            to = single((self.edges(v)[off] for v in siblings), 'String projection siblings')
            if off in (222,262):
                check(to in self.matches(self.child(dproj,off)), 'linked String helper')
            for va in (dproj, fproj):
                check(self.child(va,off)['symbol']==self.child(dproj,off)['symbol'],
                      'same compiler child')
                self.field(va,off,to,'both disjoint String set builders agree')
        # A disjoint user inlines the pair builder. Its normal and exceptional
        # paths still contain the same sort, bulk-append and cleanup helpers.
        outer = one(va for va,_ in self.refs[collect])
        outer_calls = set(self.edges(outer).values())
        check(fproj in outer_calls, 'also projects files')
        append = one(self.choices['pair_bulk'])
        check(append in outer_calls, 'same pair append')
        tail = one(outer_calls.intersection(self.choices['pair_iter_drop']))
        drop = one(outer_calls.intersection(self.choices['rows']))
        insertion = one(v for v in outer_calls if self.img.sizes.get(v)==466 and
                        [self.img.imports.get(a) for a in self.edges(v).values()]==['memcmp']*2)
        prev = self.fields[dproj,244]['destination']
        drift = prev+8
        check(drift in outer_calls and self.got[drift] in self.img.by_size[292] and
              set(self.direct(self.got[drift])).intersection(self.choices['rows']),
              'pair sort and inner Vec cleanup')
        check('bool' in self.child(pairs,212)['symbol'] or
              'bool' in self.child(pairs,230)['symbol'], 'typed pair cleanup')
        self.notes['pair_inline']=[outer,sorted(outer_calls.intersection(
            {collect,append,tail,drop,insertion,drift,fproj}))]
        for off,to in [(40,collect),(190,insertion),(212,drift),(230,drop)]:
            self.field(pairs,off,to,'pair collection, sort and cleanup in an outside inlined caller')
        for off,to in [(175,append),(235,tail)]:
            self.field(bulk,off,to,'inline bulk path agrees with compiler append and iterator drop')
        check('bulk_build_from_sorted_iter' in self.child(pairs,106)['symbol'] and
              'bulk_build_from_sorted_iter' in self.root(bulk)['symbol'] and not self.refs[bulk],
              'matching out of line bulk helper')
        self.field(pairs,106,bulk,'out-of-line pair bulk helper with matching append and cleanup')
        for off in (184,461):
            check(self.child(collect,off)['raw']==self.root(mapper)['raw'] and not self.refs[mapper],
                  'same compiler mapper')
            self.field(collect,off,mapper,'same mapper body for first and subsequent elements')
        self.field(collect,839,self.unused('rows'),'only unused Vec<(String,bool)> cleanup')
        self.field(mapper,556,self.unused('dir'),'only unused DirEntry destructor')
        if self.initial:
            self.field(mapper,174,one(self.choices['mapper_error']),'sole compiler io::Error destructor')
            return
        # The compiler's destructor body is not stable across partitions.
        # An outside caller in the same local collection group retains two
        # independently compiled calls to the same drop_in_place type.
        pred=json.loads(read(HERE/'predicate.json',PREDICATE))
        witness=self.img.ordered[self.img.ordered.index(mapper)+1]
        check(witness in self.matches(pred), 'adjacent regular-file predicate')
        meta=one(f['offset'] for f in pred['fields'] if f['symbol'].endswith('8metadata'))
        check(site(self.root(mapper),110)['symbol']==site(pred,meta)['symbol'] and
              self.edges(witness)[meta]==at_target(self.sources[mapper],mapper,110),
              'same metadata call')
        ty=self.child(mapper,174)['symbol'].split('17h')[0]
        places=[f['offset'] for f in pred['fields'] if f['kind']==4 and
                f['symbol'].split('17h')[0]==ty]
        check(len(places)==2 and 'io..error..Error' in ty,'predicate drop type')
        shared=single((self.edges(witness)[i] for i in places),'predicate cleanup')
        check(shared in outer_calls and self.img.sizes[shared]==209,'external inline cleanup')
        self.notes['predicate_cleanup']=[PREDICATE,witness,places,shared,outer]
        self.field(mapper,174,shared,'typed drops in next regular-file predicate and inlined pair caller')

    def diagnostics(self):
        v=0x15eae30
        peer=one(self.choices['schedule'])
        for off,w in [(34,b'['),(145,b']')]:
            dest=self.edges(peer)[off]
            check(self.img.at(dest,1,'.rodata')==w,'debug list punctuation')
            self.field(v,off,dest,'matching DebugList body and expected bracket')
        # In the exercise profile the formatter is shorter. The independent
        # minimal profile provides a full-size template for the same role.
        d=self.pin['duration']
        template=bytes.fromhex(d['raw'])
        names=set(self.img.literal(b'Duration'))
        methods=self.img.matches(template,d['fields'])
        methods=[m for m in methods if names.intersection(self.edges(m).values())]
        t=self.child(v,71)
        check(bytes.fromhex(t['raw'])==struct.pack('<QQQQ',0,8,8,0) and
              site(t,24)['kind']==1, 'compiler Debug vtable')
        table=single((k-24 for k,m in self.img.dyn.items() if m in methods and
                      k not in self.img.got and
                      self.img.at(k-24,32,'.data.rel.ro')==bytes.fromhex(t['raw'])),
                     'Debug vtable for Duration')
        self.field(v,71,table,'minimal-profile duration formatter and table size and alignment')
        self.notes['duration']=[peer,methods,table]
        nul=0x14ca700
        literal=bytes.fromhex(self.child(nul,14)['raw'])
        check(literal==b'Nul','QuoteError Debug variant')
        options=self.img.literal(literal)
        # The Rust string pool joins variant names. Exclude copies that
        # continue as NulError or Null, both different names.
        standalone=single((a for a in options if not self.img.at(a,8,'.rodata').startswith(
            (b'NulError',b'Null'))),'standalone Nul variant')
        self.field(nul,14,standalone,'only pooled variant outside NulError and Null strings')
        self.notes['nul_names']=options

    def freeze(self):
        for method in (self.collect,self.common,self.rayon,self.checkpoint,self.restore,
                       self.errors,self.quote,self.listing,self.writer,self.diagnostics):
            method()
        records, body = [], bytearray()
        for v,row in sorted(self.rows.items()):
            before = self.sources[v]
            fields = [self.fields[v,f['offset']] for f in row['fields'] if (v,f['offset']) in self.fields]
            pending = [dict(offset=f['offset'],width=4,kind=f['kind'],addend=-4) for f in row['fields']
                       if (v,f['offset']) not in self.fields]
            buf = bytearray(before)
            for f in fields:
                off = f['offset']
                struct.pack_into('<i',buf,off,f['destination']-v-off-4)
            records.append(dict(id=row['id'],start=v,size=len(buf),source_offset=len(body),
                                fields=fields,relocations=pending,sha256=sha(buf)))
            body.extend(buf)
        refs = {hex(v):len(q) for v,q in sorted(self.refs.items()) if
                any(v in ss for ss in self.choices.values())}
        report = dict(target_sha256=DIGEST,inputs_sha256=INPUTS,objects_sha256=OBJECTS,
                      support_sha256=SUPPORT,reader_sha256=READER,hidden=self.img.hidden,
                      cases=self.choices,observed_references=refs,links=self.notes,records=records)
        return {'prediction.json':dump(report),'placed.bin':bytes(body)}


if __name__=='__main__':
    out=Path(sys.argv[1])
    out.mkdir()
    plan=Plan(initial=sys.argv[2:]==['--initial'])
    for name,data in plan.freeze().items():
        (out/name).write_bytes(data)
        print(name,len(data),sha(data))
    print('predictions',len(plan.fields))
