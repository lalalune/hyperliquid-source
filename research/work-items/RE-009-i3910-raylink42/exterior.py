"""Static, joint holdout of all 22 target functions, including already placed fields."""
import re
from bisect import bisect_right
from model import (ROOT, SCOPE, HOLD, DIGEST, uc, require, sha, only, Image, struct, Counter,
                   defaultdict, destination, corpus, projected, LEAF, WRITE, SMALL, leaf_buffer)


class Exterior(Image):
    def __init__(self, fill):
        raw = bytearray((ROOT/uc.TARGET).read_bytes())
        require(sha(raw)==DIGEST, 'Linux x86-64 node #115 identity')
        section = only((s for s in uc.sections(raw) if s['name']=='.text'), 'code section')
        begin = section['offset']
        self.base = section['address']
        for a,b in HOLD:
            i = begin + a - self.base
            raw[i:i+b-a] = bytes([fill])*(b-a)
        super().__init__(bytes(raw), HOLD)
        del raw
        self.by_length = defaultdict(list)
        self.ordered = sorted(self.elf.fdes)
        for a in self.ordered:
            b = self.elf.fdes[a]['end']
            idx = bisect_right(HOLD,(a,b+1))-1
            if a in SCOPE:
                require(b==a+SCOPE[a], 'incomplete subject')
                continue
            if idx>=0:
                require(a>=HOLD[idx][1], 'overlapping FDE')
            if idx+1<len(HOLD):
                require(b<=HOLD[idx+1][0], 'intersecting FDE')
            self.by_length[b-a].append(a)
        require(all(a in self.elf.fdes for a in SCOPE), 'subject FDEs')
        self.text = self.elf.data[begin:begin+section['size']]
        self.tables = dict(self.descriptors())
        self.uses = self.leas()
        self.address_taken = set(self.pointer.values())
        self.orphans = sorted(p for p in self.tables if self.unused(p))

    def body(self,a):
        return self.read('.text',a,self.elf.fdes[a]['end']-a)

    def descriptors(self):
        for slot,v in sorted(self.pointer.items()):
            t = slot-24
            if v not in self.elf.fdes or self.pointer.get(slot+8) not in self.elf.fdes:
                continue
            if not self.contains('.data.rel.ro',t,40):
                continue
            z,n,k,b,c = struct.unpack('<5Q',self.read('.data.rel.ro',t,40))
            if z or b or c or not k or k&(k-1) or k>256 or n>0x100000 or n%k:
                continue
            if t in self.pointer and self.pointer[t] not in self.elf.fdes:
                continue
            yield t,(n,k,self.pointer.get(t,0),v,self.pointer[slot+8])

    def leas(self):
        # Include overlapping, even unaligned instruction candidates. False
        # positives remove potential orphans. This is not a complete xref graph.
        hits = defaultdict(list)
        for match in re.finditer(rb'(?=\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]....)',self.text,re.S):
            i = match.start()+2
            dst = destination(self.text,self.base,i)
            if dst in self.tables:
                pc = self.base+i
                owner = self.ordered[bisect_right(self.ordered,pc)-1]
                require(owner not in SCOPE or self.elf.fdes[owner]['end']<=pc, 'hidden LEA')
                hits[dst].append([pc,owner])
        return hits

    def unused(self,t,omit=None):
        return t not in self.address_taken and all(a==omit for f,a in self.uses[t])

    def matches(self,m):
        raw = bytes.fromhex(m['body'])
        fs = m['fields']
        require(projected(raw,fs)==raw, 'unplaced compiler model required')
        return [a for a in self.by_length[len(raw)] if projected(self.body(a),fs)==raw]

    def bindings(self,a,m):
        raw = self.body(a)
        out = defaultdict(list)
        for f in m['fields']:
            slot = destination(raw,a,f['offset'])
            if 'leaf' in f and self.tables.get(slot,())[:2] != tuple(f['leaf'][1:]):
                return None
            out[f.get('role','leaf')].append(slot)
        return dict(out)

    def siblings(self,kind):
        hits = {}
        for p,idx,m in corpus(kind):
            for a in self.matches(m):
                fields = self.bindings(a,m)
                if fields is None:
                    continue
                if a in hits:
                    require(fields==hits[a]['refs'], 'conflicting exterior roles')
                    continue
                hits[a]=dict(origin=p,model=idx,refs=fields)
        return dict(sorted(hits.items()))


def exterior_roles(view,roots):
    # All observations come from full-sized matched non-subject FDEs.
    matches = {}
    collected = defaultdict(dict)
    indirect = set()
    def absorb(a,refs):
        for role,slots in refs.items():
            if role in ('leaf','group','step'):
                continue
            slot = only(set(slots),'multiple values '+role)
            collected[role][a] = slot
    for entry in (LEAF[0],*WRITE,SMALL):
        m = roots[entry]
        found = view.matches(m)
        matches[hex(entry)] = [hex(p) for p in found]
        for a in found:
            refs = view.bindings(a,m)
            require(refs is not None, 'exterior sibling layout')
            absorb(a,refs)
    require(len(matches[hex(LEAF[0])])==2 and sum(len(matches[hex(a)]) for a in WRITE)==7,
            'constructor/writer siblings')
    categories = {name:view.siblings(name) for name in ('maps','lists','groups')}
    for family,rows in categories.items():
        for a,item in rows.items():
            absorb(a,item['refs'])
    roles = {role:only(set(v.values()), 'conflicting '+role) for role,v in collected.items()}
    roles['buffer'] = only(view.matches(leaf_buffer()), 'buffer constructor')
    roles['memcpy'] = only(view.extern['memcpy'], 'memcpy')
    require(roles['resume']==view.plt['_Unwind_Resume'], 'resume')
    require(roles['literal0'] + 16 == roles['literal16'] and
            view.contains('.rodata',roles['literal0'],32), 'split literal')
    require(view.contains('.rodata',roles['format'],1), 'format string')
    large = {}
    for packet,idx,m in corpus('groups'):
        if m['payload']=='large' and 2<=m['count']<=9:
            addr = only(view.matches(m),'large payload group')
            require(bool(categories['groups'][addr]['refs']['drop']), 'drop expected')
            large[m['count']]=addr
    require(set(large)==set(range(2,10)), 'large group arities')
    for role,dst in roles.items():
        if role in ('format','literal0','literal16','memcpy','resume'):
            continue
        if role in ('buffer','drop','io_drop'):
            require(dst in view.elf.fdes and dst not in SCOPE, 'outside direct role '+role)
        else:
            require(view.contains('.got',dst,8) and view.pointer[dst] in view.elf.fdes,
                    'GOT '+role)
            indirect.add(role)
    # One destination here names a hidden function via a data relocation.
    # Never use that body's contents as an anchor.
    require(view.pointer[roles['u64_children']] in LEAF, 'length constructor')
    require(view.pointer[roles['u64_visit']] in view.matches(roots[WRITE[1]]), 'length visitor')
    info = dict(copies=matches, family_counts={k:len(v) for k,v in categories.items()},
                roles={r:dict(operand=hex(d), final=hex(view.pointer[d]) if r in indirect else None,
                              witnesses=[hex(a) for a in sorted(collected[r])])
                       for r,d in sorted(roles.items())},
                groups={str(k):hex(a) for k,a in large.items()})
    return roles, large, categories, info
