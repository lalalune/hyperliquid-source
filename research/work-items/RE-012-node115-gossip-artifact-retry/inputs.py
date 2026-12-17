"""Export node #115 observations before modeling the IO callbacks in Rust."""
import sys
import itertools
from retry import Retry, HERE, load_image
from lifecycle import Lifecycle
from payload import LEFT, RIGHT

MAX=(1<<64)-1
NUMBERS=[b'',b'0',b'32',b'+0',b'000032',b'+0012',b'-0',b'-1',b'++2',b'22.',b'12x',
         b'\t+001\n',b'0x20',b'\x0b46\x0c',b'\xc2\xa0'+b'2'+b'\xe3\x80\x80',
         b'2 1',b'_',b'\0',b'23\0',b'+',b'-',b'3'*16,b'3'*17,b'0'*40+b'45',
         b'1844674407370955161z',b'1844674407370955162z',b'18446744073709551620',
         *[str(n).encode() for n in (2**63-1,2**63,MAX-1,MAX,MAX+1,10**40)]]
FAILURES=[(-1,b''),(1,b'99'),(0,b'\xff')]
csv=lambda rows:','.join(map(str,rows))


def scripts():
    for n in range(4):
        for prefix in itertools.product(FAILURES,repeat=n):
            for value in NUMBERS:
                yield [*prefix,(0,value)]
    yield from itertools.product(FAILURES,repeat=4)


def index_rows(run):
    rows=['attempts\twaits\tindex\terror']
    for script in scripts():
        found=run.index(script)
        assert len(run.attempts)==len(script)
        assert all(n==0 for _,n in run.waits)
        rows.append('\t'.join([csv(f'{status}={data.hex()}' for status,data in script),
             csv(s for s,_ in run.waits),'-' if found is None else str(found),
             '-' if run.number_error is None else str(run.number_error)]))
    return '\n'.join(rows)+'\n'


def scenarios(run):
    rows=['chain\tcache_or_current\tindex\tfault\toutcome\toperations']
    faults=['none','index','download','save']
    for chain,cache,index,fault in itertools.product(range(4),('good','miss','bad'),
                                                    (0,16,32,MAX),faults):
        result,trace=run.startup(chain,cache,index,fault)
        rows.append('\t'.join([str(chain),cache,str(index),fault,result,csv(trace)]))
    indexes=[0,1,16,32,2**63,MAX-1,MAX]
    for chain,current,index,fault in itertools.product((2,3),indexes,indexes,faults):
        result,trace=run.tick(chain,current,index,fault)
        rows.append('\t'.join([str(chain),str(current),str(index),fault,result,csv(trace)]))
    return '\n'.join(rows)+'\n'


def signers(run):
    rows=['chain\tid\taddress']
    for chain in (2,3):
        run.start()
        for offset,kind in [(1,LEFT),(11,RIGHT)]:
            rows.extend(f'{chain}\t{i}\t{addr.hex()}' for i,addr in
                        enumerate(run.build(kind,chain),offset))
    return '\n'.join(rows)+'\n'


def tables(retry,life,write):
    result={}
    for file,body in [('indexes',index_rows(retry)),('lifecycle',scenarios(life)),
                      ('addresses',signers(retry))]:
        path=HERE/(file+'.tsv')
        if write:
            path.write_bytes(body.encode())
        assert path.read_bytes()==body.encode()
        result[file]=len(body.splitlines())-1
    return result


if __name__=='__main__':
    im=load_image()
    print(tables(Retry(im,sys.argv[1]),Lifecycle(im),sys.argv[2:]==['--write']))

