"""Build fixtures from observed sampler instructions and compare all admitted representations."""
import hashlib
from pathlib import Path
from samplers import x, require, Steps
from walk import Walk

HERE = Path(__file__).resolve().parent
NUMERIC = [*range(13),*range(15,20)]


def timings():
    for aws in range(79):
        yield 0,NUMERIC[aws%18],aws,(1,5),(2,4)
        for tag in range(6):
            yield 1,tag,aws,(1,5),(2,4)
    for kind in (0,1):
        edges = [(-(1<<63),0),(-1,999999999),(0,0),(0,1),(0,999999999),
                 (1,118000000),(4,137000000),(1<<53,7),((1<<63)-1,999999999)]
        for i,a in enumerate(edges):
            for j,b in enumerate(edges):
                tag = [0,13,14,1<<32,1<<63,(1<<64)-1][i%6] if kind==0 else j%6
                yield kind,tag,21,a,b


def check_file(name,lines,write):
    data = ('\n'.join(lines)+'\n').encode()
    file = HERE/name
    if write:
        file.write_bytes(data)
    require(file.read_bytes()==data,name)
    return dict(cases=len(lines)-1,sha256=hashlib.sha256(data).hexdigest())


def timing_table(machine,write):
    rows = ['kind\ttag\taws\tsec\tns\tend_sec\tend_ns\tnext_sec\tnext_ns\tname\tprimary\tsecondary\telapsed']
    for index,(kind,tag,aws,a,b) in enumerate(timings()):
        new = (17-index,12345+index)
        args = (kind,tag,aws,a,b,new)
        name,p,s,elapsed = machine.sample(*args)
        require(machine.sample(*args,repeat=True)==elapsed,'existing observer')
        rows.append('\t'.join(map(str,[kind,tag,aws,*a,*b,*new,name,p,s,elapsed])))
    return check_file('timings.tsv',rows,write)


def grouping_table(machine,write):
    rows = ['kind\tseconds\tinput_days\tinput_counts\tpairs\tcollections']
    for kind in (0,1):
        for days in [(1,),(1,1),(1,2),(2,1,2),(1,2,3),(3,2,1,3,1,2),(1,2,3,4,5,6)]:
            # A bounded leaf and two equivalent runs in a wrapped flat buffer.
            values = [(i,d,(i%3)+1) for i,d in enumerate(days)]
            for seconds in (0,359,360,361,3599,3600,86399):
                groups,ptrs = machine.walk(kind,values,seconds)
                for head in (0,10,21):
                    require(machine.walk(kind,values,seconds,head)==(groups,ptrs),'storage mode')
                require(all(ptr==list(range(0,len(groups)*32,32)) for ptr in ptrs),'pointer stride')
                pairs = ','.join(f'{day}:{count}:{key}' for day in sorted(groups) for count,key in groups[day])
                rows.append('\t'.join(map(str,[kind,seconds,','.join(str(d) for d in days),
                    ','.join(str(n) for _,_,n in values),pairs,len(ptrs)])))
    return check_file('groups.tsv',rows,write)


if __name__=='__main__':
    im = x.load_image()
    print(timing_table(Steps(im),False))
    print(grouping_table(Walk(im),False))
