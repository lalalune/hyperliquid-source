"""Use the actual #115 writer, both lock readers and the startup quorum."""
import itertools
import math
from driver import Artifact
from snapshot import HERE, LEFT, LOCK, PAIRS, READERS, CONFIG, key, load_image, struct


def policies():
    for tree in (False,True):
        for size in ([1,3,11] if tree else [0,1,3,11,64]):
            for mode in ('match','absent','wrong'):
                if not size and mode!='absent':
                    continue
                rows=[(i,i) for i in range(8,8+size)]
                if mode!='absent':
                    rows[0]=(7,7 if mode=='match' else 6)
                edge=1.0/max(1,size)
                for fraction in (0.0, -0.0, edge, math.nextafter(edge,0), 0.5, 1.0, math.nan):
                    yield rows,fraction,tree


def encoded(rows,f,tree):
    return [','.join(f'{k}={v}' for k,v in rows),struct.pack('>d',f).hex(),str(int(tree))]


def setup(run):
    run.init()
    x,y=run.build(LEFT,2)
    run.lookup={1:x,2:y,7:key(7)}
    return [x.hex(),y.hex()]


def project(run,reader,track,old,new):
    run.start(track)
    def value(policy,index,at):
        rows,f,tree=policy
        return run.value([(key(k),key(v)) for k,v in rows],f,tree,index,at)
    before=value(old,77,PAIRS)
    after=value(new,78,PAIRS+4096)
    run.publish(before)
    run.snapshot(reader)
    idx,ops=run.poll(77,78,after)
    assert idx==78 and ops==['index','download','save','sleep']
    assert run.memory.bytes_at(LOCK+8,64)==after
    # Force stale references to fail after the writer freed the old backing.
    run.memory.put_bytes(PAIRS,bytes([0xef])*4096)
    first=run.vote_map()
    run.snapshot(reader)
    second=run.vote_map()
    return first,second


def table(run):
    addresses=setup(run)
    fixtures=list(policies())
    lines=['reader\ttrack\tfirst\told\told_bits\told_tree\tnew\tnew_bits\tnew_tree\ttag1\tcalls1\ttag2\tcalls2']
    for i,reader,track in itertools.product(range(len(fixtures)),READERS,(False,True)):
        old=fixtures[i]
        new=fixtures[(i+len(fixtures)//2+1)%len(fixtures)]
        outcomes=project(run,reader,track,old,new)
        row=[hex(reader),str(int(track)),','.join(addresses),*encoded(*old),*encoded(*new)]
        for (tag,trace),(rows,f,_) in zip(outcomes,(old,new)):
            expected=dict(rows)
            valid=int(expected.get(7)==7)
            assert trace==([1,2,7] if 7 in expected else [1,2])
            assert tag==(68 if f==0 or not f*len(rows)>=valid else 61)
            row.extend([str(tag),','.join(map(str,trace))])
        assert [e[0] for e in run.events]==(
            ['exchange','exchange']+['report']*track+['exchange','clone','release'])*2
        lines.append('\t'.join(row))
    return '\n'.join(lines)+'\n'


if __name__=='__main__':
    import sys
    run=Artifact(load_image())
    data=table(run)
    path=HERE/'cases.tsv'
    if sys.argv[1:]==['--write']:
        path.write_text(data, encoding="utf-8")
    assert path.read_bytes()==data.encode()
    print(len(data.splitlines())-1,'cases',run.machine.steps,'steps',len(run.machine.seen),'visited')
