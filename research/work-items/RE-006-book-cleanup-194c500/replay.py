"""Follow the still-masked Result cleanup to predict four sets of reader operands."""
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
PARENT = Path('research/work-items/RE-006-book-user-state-194c500')
sys.path.insert(0, str(PARENT))
from link import links, inputs
from paths import relative

RESULT, STATE, TREE, OPTIONAL, TRIGGER = 0x1b68, 0xb90, 0x4ee, 0x1b1b, 0x1d38
DIS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

def mask(body, spec):
    out = bytearray(body)
    for i in spec['fields']:
        out[i:i+4] = bytes(4)
    return bytes(out)

def lookup(image, spec):
    raw = bytes.fromhex(spec['masked'])
    return sorted(a for a,b in image.extents if b-a == len(raw)
                  and mask(image.body(a,b), spec) == raw)

def branch(image, a, at, mnemonic='call'):
    p = a+at
    ins = next(DIS.disasm(image.body(p-1,p+4),p-1))
    assert ins.mnemonic == mnemonic and ins.size == 5
    return relative(image,p)

class Cleanup(links.Linker):
    def prepare(self):
        super().prepare()
        im = self.image
        symbols, windows = inputs()
        self.plans = {}
        for row,w in zip(symbols['windows'],windows,strict=True):
            start = w['start']
            fields = {f['offset']:f for f in row['fields']}
            spec = {i:symbols['bodies'][fields[i]['body']] for i in (RESULT,STATE,TREE,OPTIONAL,TRIGGER)}
            if not self.plans:
                groups = {i:lookup(im,spec[i]) for i in (STATE,OPTIONAL,TRIGGER)}
                assert list(map(len,groups.values())) == [12,12,24]
            result = branch(im,start,RESULT)
            assert (result,result+68) in im.extents
            stub = mask(im.body(result,result+68), spec[RESULT])
            diffs = [i for i,(x,y) in enumerate(zip(stub,bytes.fromhex(spec[RESULT]['masked']))) if x!=y]
            assert diffs in ([],[38,39]) and stub[5:7] == b'\x0f\x81'
            state = relative(im,result+7)
            assert state in groups[STATE]
            tree = branch(im,state,13)
            assert (tree,tree+730) in im.extents
            compiled = bytes.fromhex(spec[TREE]['masked'])
            actual = mask(im.body(tree,tree+730),spec[TREE])
            # Preserve both failed comparisons. No byte swapping during placement.
            mismatch = [i for i,(x,y) in enumerate(zip(compiled,actual)) if x!=y]
            assert len(mismatch)==14 and all(67<=i<75 or 428<=i<436 for i in mismatch)
            for i in (67,428):
                ops = [[(m,o) for _,_,m,o in DIS.disasm_lite(b[i:i+8],i)] for b in (compiled,actual)]
                assert ops == [[('mov','eax, 0'),('mov','rdi, rbx')],[('mov','rdi, rbx'),('mov','eax, 0')]]
            def pair(a,offsets):
                return tuple(branch(im,a,i,"jmp" if i in (137,26,84) else "call") for i in offsets)
            def signature(a):
                return pair(a,(13,73,108,137,146))
            same = [a for a in groups[STATE] if signature(a)==signature(state)]
            assert len(same)==4
            rank = same.index(state)
            def select(i, sites, refs):
                peers = [a for a in groups[i] if pair(a,sites)==pair(state,refs)]
                assert len(peers)==4
                return peers[rank]
            optional = select(OPTIONAL,(35,84),(73,108))
            trigger = select(TRIGGER,(26,34),(137,146))
            targets = {STATE:state,TREE:tree,OPTIONAL:optional,TRIGGER:trigger}
            plan = {f['offset']:(addr,'cleanup-'+hex(i)) for i,addr in targets.items()
                    for f in row['fields'] if f.get('code') == fields[i]['code']}
            assert len(plan)==11 and RESULT not in plan
            self.plans[start] = plan
            print('cleanup',hex(start),hex(result),diffs,'rank',rank,*map(hex,targets.values()))
    def predict(self,field,start):
        if field['offset'] in self.plans[start]:
            assert field['kind']==4 and field['addend']==-4
            return self.plans[start][field['offset']]
        return super().predict(field,start)

links.Linker = Cleanup
links.HERE = HERE
links.REL = 'research/work-items/'+HERE.name
register = links.update_registry

def replace(previous,records):
    live = json.loads((HERE/'previous.json').read_text())['windows']
    assert [w['prior_candidate'] for w in live] == previous
    return register(live,records)

links.update_registry = replace
if __name__ == '__main__':
    links.main()
