import hashlib
import sys
from pathlib import Path
from static_flow import elf, md

start = 0x24cd630
target = elf[start-4096:start-4096+283]
built = Path(sys.argv[1]).read_bytes()
for body in (target,built):
    print(len(body), hashlib.sha256(body).hexdigest(), body.hex())
diff = [i for i,(x,y) in enumerate(zip(target,built)) if x != y]
print('raw mismatched offsets',diff,'length delta',len(built)-len(target))
assert len(built)==285 and len(diff)==56


def graph(body):
    table = {}
    cursor = start
    for i in md.disasm(body,start):
        assert i.address == cursor
        cursor += i.size
        assert i.mnemonic != 'call' and 'rip' not in i.op_str
        edges = [] if i.mnemonic in ('ret','jmp') else [cursor]
        label = i.bytes.hex()
        if i.mnemonic.startswith('j'):
            edges.append(i.operands[0].imm)
            label = i.mnemonic
        table[i.address] = (label, edges, i.mnemonic in ('nop','jmp'))
    assert cursor == start+len(body)
    return table


def compare(left,right):
    def step(t,p,seen):
        chain = set()
        while True:
            assert p not in chain
            chain.add(p)
            seen.add(p)
            label,edges,skip = t[p]
            if not skip:
                return p,label,edges
            p, = edges

    done,ls,rs = set(),set(),set()
    pending = [(start,start)]
    while pending:
        x,y = pending.pop()
        a,l,u = step(left,x,ls)
        b,r,v = step(right,y,rs)
        if (a,b) in done:
            continue
        assert l == r and len(u)==len(v), (hex(a),hex(b),l,r)
        done.add((a,b))
        pending.extend(zip(u,v))
    assert ls == left.keys() and rs == right.keys()
    print('all instructions reached',len(ls),len(rs),'paired states',len(done))


compare(graph(target),graph(built))
for offset in (0x6f,0x43):
    bad = bytearray(built)
    bad[offset] ^= 1 if offset == 0x6f else 4
    try:
        compare(graph(target),graph(bad))
    except (AssertionError,KeyError) as e:
        print('rejected mutation',hex(offset),e)
    else:
        raise AssertionError('mutation survived')
