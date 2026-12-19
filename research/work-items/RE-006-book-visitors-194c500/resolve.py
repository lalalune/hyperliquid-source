"""Predict the six reader layouts from the visitor graph and held-out groups."""
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
PREV = Path('research/work-items/RE-006-book-cleanup-194c500')
sys.path.insert(0, str(PREV))
import replay as prior
from paths import SPOT, relative


links = prior.links
SEQ, SET, QUEUE, TRIG, UNTRIG = 0xc7f, 0x231, 0x368, 0x2fa, 0x3f9
RESULT, STATE, TREE, OPTIONAL, TRIGGER = 0x1b68, 0xb90, 0x4ee, 0x1b1b, 0x1d38
VISITS = {0xf65: 0x1e, 0x112f: 0x28, 0x11bc: 0x28}
WRAP, NAME, ERROR = 0x11ed, 0x19fc, 0x117f
LABEL = b'struct UserStateSerde'


def visitors(im, matches):
    """Partition the 351 instances of each visitor by the Expected::fmt method."""
    families = {}
    for key, offset in VISITS.items():
        by_table = {}
        for a in matches[key]:
            vt = relative(im, a+offset)
            method = im.relative.get(vt+24)
            if not method or (method,method+25) not in im.extents:
                continue
            label = relative(im, method+14) - im.rodata_va
            if label < 0 or im.rodata[label:label+len(LABEL)] != LABEL:
                continue
            assert im.body(method+18,method+25) == bytes.fromhex('ba15000000ffe0')
            assert vt not in by_table
            by_table[vt] = a
        assert len(matches[key]) == 351 and len(by_table) == 6
        families[key] = by_table
    assert all(sorted(f)==sorted(by_table) for f in families.values())
    tables = sorted(by_table)
    methods = [im.relative[t+24] for t in tables]
    assert len(set(methods)) == 3 and methods[::2] == methods[1::2]
    print('Expected', *[f'{t:#x}->{m:#x}' for t,m in zip(tables,methods)])
    return tables, families


def names(im):
    found = []
    for a,b in sorted(im.extents):
        if b-a != 5542:
            continue
        refs = [relative(im,a+i+3) for i in (0x140e,0x1417,0x1432)]
        u,v,c = refs
        assert (v,c) == (u-1,u+1)
        for i in (0x140e,0x1417,0x1432):
            op = next(prior.DIS.disasm(im.body(a+i,a+i+7),a+i))
            assert op.mnemonic == 'lea' and 'rip' in op.op_str and op.size == 7
        pos = v-im.rodata_va
        assert pos>=0 and im.rodata[pos:pos+3] == b'VUC'
        found.append(u)
        print('VUC',hex(a),*map(hex,refs))
    assert len(found)==3
    return found


def container(im, starts, group, key, field, matches, tree, calls):
    # Derive the any_num GOT slot from both *other* pairs. Never use the
    # current pair or the second call in any reader as a training example.
    slots = {relative(im,prior.branch(im,s,key)+field)
             for j,s in enumerate(starts) if j//2 != group}
    slot, = slots
    assert slot in im.relative
    choices = sorted(calls[field,slot])
    assert len(choices)==3
    a,size = choices[group]
    if key == SET:
        assert [n for _,n in choices]==[2310,2310,2126]
        assert prior.branch(im,a,0x16b if size==2310 else 0x16a)==tree
    else:
        assert size==2495
    assert (a in matches[key]) == (size!=2126)
    return a


class VisitorLinker(prior.Cleanup):
    def prepare(self):
        # Bypass the older Result-seeded prediction. No reader cleanup
        # operands are used to find the state or the incoming Result call.
        super(prior.Cleanup, self).prepare()
        im = self.image
        symbols, windows = prior.inputs()
        starts = [w['start'] for w in windows]
        assert starts==sorted(starts)
        fields = {f['offset']:f for f in symbols['windows'][0]['fields']}
        def spec(k):
            return symbols['bodies'][fields[k]['body']]
        keys = (SEQ, STATE, OPTIONAL, TRIGGER, SET, QUEUE, TRIG, WRAP, *VISITS)
        matches = {k:prior.lookup(im,spec(k)) for k in keys}
        assert spec(TRIG)['masked']==spec(UNTRIG)['masked']
        assert spec(TRIG)['fields']==spec(UNTRIG)['fields']
        assert [len(matches[k]) for k in keys[:8]] == [6,12,12,24,10,9,462,6]
        tables, families = visitors(im,matches)
        letters = names(im)
        calls = {}
        for a,b in im.extents:
            for field in (0xa8,0xb8):
                if b>a+field+4 and im.body(a+field-2,a+field)==b'\xff\x15':
                    slot = relative(im,a+field)
                    calls.setdefault((field,slot),[]).append((a,b-a))
        self.plans = {}
        edge = lambda a,i: prior.branch(im,a,i)
        for j,(start,row) in enumerate(zip(starts,symbols['windows'],strict=True)):
            g = j//2
            rank = int(start in SPOT)
            ordered = sorted(matches[SEQ], key=lambda x:edge(x,0x4bb))
            seq = ordered[2*g+rank]
            optional = edge(seq,0x4bb)
            assert optional in matches[OPTIONAL]
            state, = [a for a in matches[STATE] if edge(a,0x11e)==optional]
            tree, trigger = edge(state,13), edge(state,0x12a)
            assert trigger in matches[TRIGGER]
            result, = [a for a,b in im.extents if b-a==68 and
                       im.body(a+5,a+7)==b'\x0f\x81' and relative(im,a+7)==state]
            stub = prior.mask(im.body(result,result+68),spec(RESULT))
            diff = [i for i,(x,y) in enumerate(zip(stub,bytes.fromhex(spec(RESULT)['masked']))) if x!=y]
            assert diff==([38,39] if g==1 else [])
            trig, = [a for a in matches[TRIG] if edge(a,0x1a3)==trigger]
            # Non-optional drop has the same two component edges as Option.
            siblings = []
            for w in matches[WRAP]:
                u = edge(w,0xc0)
                assert u in matches[TRIG]
                drop = edge(u,0x1a3)
                assert (drop,drop+108) in im.extents
                if (relative(im,drop+26),edge(drop,34)) == (relative(im,optional+84),edge(optional,35)):
                    siblings.append((drop,u,w))
            assert len(siblings)==2
            options = sorted(edge(x,0x4bb) for x in matches[SEQ] if edge(x,0x34e)==tree)
            assert len(options)==2
            drop,untrig,wrap = sorted(siblings)[options.index(optional)]
            # Cross-check only. Neither market GOT slot selects a map.
            for key, selected in ((TRIG,trig),(UNTRIG,untrig)):
                peers = {relative(im,edge(s,key)+0xa7) for s in starts
                         if s!=start and (s in SPOT)==bool(rank)}
                assert peers=={relative(im,selected+0xa7)}
            error = edge(trig,0x701)
            assert edge(untrig,0x701)==error
            vt = tables[2*g+rank]
            if g==1:
                peer = next(s for s in starts[:2] if (s in SPOT)==bool(rank))
                num = im.relative[relative(im,peer+0xc2)]
                assert relative(im,edge(num,0x53)+0x28)==vt
            choices = {SEQ:seq, STATE:state, TREE:tree, OPTIONAL:optional, TRIGGER:trigger,
                       RESULT:result, TRIG:trig, UNTRIG:untrig, WRAP:wrap,
                       SET:container(im,starts,g,SET,0xa8,matches,tree,calls),
                       QUEUE:container(im,starts,g,QUEUE,0xb8,matches,tree,calls)}
            choices.update({k:f[vt] for k,f in families.items()})
            assert edge(choices[QUEUE],0x833)==error
            local = {f['offset']:f for f in row['fields']}
            plan = {}
            for key,addr in choices.items():
                prefix = 'cleanup-' if key in (STATE,TREE,OPTIONAL,TRIGGER) else 'visitor-'
                for i,f in local.items():
                    if f.get('code') == local[key]['code']:
                        assert f['kind']==4 and f['addend']==-4 and i not in plan
                        plan[i] = (addr,prefix+hex(key))
            assert local[NAME]['bytes']=='55' and local[NAME]['kind']==2
            plan[NAME] = (letters[g],'visitor-U')
            if g==1:
                assert local[ERROR]['kind']==4 and 'decode5Error' in local[ERROR]['code']
                plan[ERROR] = (error,'visitor-error')
            assert len(plan)==28+(g==1)
            self.plans[start] = plan
            print('graph',hex(start),*map(hex,(seq,optional,state,result,tree,trigger,trig,drop,untrig,wrap,error,vt)))

    def predict(self,field,start):
        if field['offset'] in self.plans[start]:
            return self.plans[start][field['offset']]
        return super().predict(field,start)


def register(previous,records):
    frozen = json.loads((HERE/'previous.json').read_text())['windows']
    assert [w['prior_candidate']['prior_candidate'] for w in frozen]==previous
    return prior.register(frozen,records)


links.Linker = VisitorLinker
links.HERE = HERE
links.REL = HERE.relative_to(Path.cwd()).as_posix()
links.update_registry = register
if __name__=='__main__':
    links.main()
