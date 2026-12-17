"""Initial NV cutoffs, channel pair and ordered address slots."""
from random import Random
from state115 import Startup, MAX


def boots():
    rng = Random(600)
    for i in range(80):
        def rounds(n):
            if i%3==1:
                return list(range(MAX-n+1,MAX+1))
            if i%3==2:
                return list(range(n))
            return sorted(rng.getrandbits(64) for _ in range(n))
        def layout(n):
            if n<=23 and rng.randrange(2):
                return None
            cap = n+rng.randrange(6)
            return [cap,rng.randrange(cap) if cap else 0]
        j,s = rounds(i%31),rounds((i*13)%31)
        order = None if i%5==0 else [rng.choice([None,rng.getrandbits(32)]) for _ in range(i%19)]
        yield [j,s,layout(len(j)),layout(len(s)),order,rng.getrandbits(64)]


def seed_rows(machine):
    data = []
    for inputs in boots():
        j,s,jl,sl,order,ms = inputs
        expected = [[max(j,default=0),max(s,default=0)],order or [],ms]
        actual = machine.seed(*inputs)
        assert actual==expected
        data.append([inputs,actual])
    return data


def controls(im):
    rows = [[7,16],[1,2,83],[4,3],None,[13,None],99]
    out = {}
    for pc,patches,expected in [
        (0x2cc2474,[0x4c,0x89,0xb4],[83,83]),
        (0x2cc247c,[0x48,0x89,0x9c],[16,16]),
    ]:
        m = Startup(im,{pc+i:b for i,b in enumerate(patches)})
        result = m.seed(*rows)
        assert result[0]==expected
        out[hex(pc)] = [bytes(patches).hex(),result[0]]
    return out
