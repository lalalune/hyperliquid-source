"""Offline structural checks on the two independent codec runs."""
from collections import Counter
from pathlib import Path
from struct import pack,unpack_from
import re
from objects43 import HERE,digest,require

VENDOR=Path('src/node115-db/vendor/librocksdb-sys-0.11.0+8.1.1/rocksdb')
L32=2**32-1
L64=2**64-1
CROSS='00b1a2c3b1ba63175fa025841f9d7a6eb2985a84edf3e86e238dcebd0f319ce8'
OUTPUT='32f5ac5e436d42881825bc7efc0ced89d712813735e32c2b373f55d8d76558c5'
CASES='77d35c6d5836b57d389628f296c064dc64cfd9ca16c45a6550655235d35eb665'


def vi(data):
    n=0
    for i,a in enumerate(data[:5]):
        n|=(a&127)<<(7*i)
        if not a&128:return n&L32,data[i+1:]
    return None,None


def xxh3_short(data):
    """Only the 33..64 byte cases here, using the vendored XXH3 constants."""
    require(33<=len(data)<=64,'outside fixture checksum subset')
    text=(VENDOR/'util/xxhash.h').read_text().split('XXH3_kSecret[XXH_SECRET_DEFAULT_SIZE] = {',1)[1]
    constants=bytes(int(x,16) for x in re.findall('0x[0-9a-fA-F]{2}',text.split('}',1)[0]))
    require(len(constants)==192,'xxhash constants')
    acc=len(data)*0x9e3779b185ebca87
    for i,off in enumerate((0,len(data)-16,16,len(data)-32)):
        x,y=unpack_from('<QQ',data,off)
        first,second=unpack_from('<QQ',constants,i*16)
        value=(x^first)*(y^second)
        acc+=(value>>64)^(value&L64)
    a=acc&L64
    a=((a^(a>>37))*0x165667919e3779f9)&L64
    return (a^(a>>32))&L32


def checkword(data,tag,version):
    if version:return (xxh3_short(data)^(tag*0x6b9083d9))&L32
    c=L32
    for a in data+bytes([tag]):
        c^=a
        for _ in range(8):c=(c>>1)^(0x82f63b78 if c&1 else 0)
    c^=L32
    return (((c>>15)|(c<<17))+0xa282ead8)&L32


def plain(version):
    n=144+37*version
    v=(b'abcdEF'*60)[:n]if version%2 else b'Q'*n
    def length(z):return bytes([128|(z&127),z>>7])
    return (bytes([0,12])+length(n)+b'acct'+pack('<Q',257)+v+
            bytes([4,10])+length(n-3)+b'-z'+pack('<Q',513)+v[3:]+pack('<II',0,1))


def header(body):
    require(body[:4]==bytes.fromhex('28b52ffd')and len(body)>=6,'modern marker')
    flags=body[4]
    single=bool(flags&32)
    w=(0,1,2,4)[flags&3]
    j=5+int(not single)
    ident=int.from_bytes(body[j:j+w],'little')
    j+=w
    z=(int(single),2,4,8)[flags>>6]
    length=int.from_bytes(body[j:j+z],'little')+256*(z==2) if z else None
    return dict(id=ident,content=length,offset=j+z,checksum=bool(flags&4),
                window_log=None if single else 10+(body[5]>>3))


def frame(row):
    ty,version,codec,text,footer,other,*extra=row
    v,tag=int(version),int(codec)
    data=bytes.fromhex(text)
    tail=bytes.fromhex(footer)
    require(0<=v<=5 and tag in (7,64) and data[-5]==tag,'SST tag')
    if v==0:
        require(len(tail)==48 and tail[-8:]==bytes.fromhex('57fb808b247547db'),'legacy footer')
        handles=tail[:-8]
    else:
        require(len(tail)==53 and tail[0]==4 and tail[-12:]==pack('<I',v)+bytes.fromhex('f7cff485b741e288'),
                'versioned footer')
        handles=tail[1:-12]
    meta,handles=vi(handles)
    meta_size,handles=vi(handles)
    index,handles=vi(handles)
    index_size,pad=vi(handles)
    require(index==len(data) and index_size>0 and meta>=index+index_size+5 and meta_size>0 and
            not any(pad),'block handles')
    payload=data[:-5]
    got=int.from_bytes(data[-4:],'little')
    require(checkword(payload,tag,v)==got,'trailer checksum')
    for bad in [1,71-tag]:
        require(checkword(payload,bad,v)!=got,'mis-tagged checksum')
    cap,body=vi(payload)
    raw=plain(v)
    require(cap==len(raw),'prefix')
    h=header(body)
    require(h['id']==0 and h['content']==len(raw),'SST frame type')
    block=int.from_bytes(body[h['offset']:h['offset']+3],'little')
    require(block&7==5 and h['offset']+3+(block>>3)+4*h['checksum']==len(body),'single compressed block')
    if ty=='sst':
        require(bytes.fromhex(other)==raw and not extra,'logical block')
    else:
        require(ty=='dictionary'and bytes.fromhex(other)==raw[:128] and
                extra==['codec-error','20','0'],'sampled dict')
    return [v,tag,int(ty=='dictionary'),cap,len(body)]


def negative(row):
    bad=row[:]
    damaged=bytearray.fromhex(row[3])
    damaged[-1]^=1
    bad[3]=damaged.hex()
    try:
        frame(bad)
    except ValueError as e:
        require(str(e)=='trailer checksum','unexpected rejection')
        return
    raise ValueError('checksum corruption accepted')


def from_hex(x):
    return b'' if x=='-' else bytes.fromhex(x)


def controls(rows):
    failures={
        10:['magic-changed'],16:['window-log32'],20:['raw-dict-absent','changed-frame-size'],
        22:['raw-dict-changed','inner-checksum-changed'],32:['trained-absent','trained-id-changed'],
        70:['less-space','no-space','multi-small'],
        72:['skip-short','trailing','trailing-long','body-truncated','foreign-snappy','foreign-raw','foreign-lz4']}
    expected={name:code for code,names in failures.items()for name in names}
    count=Counter()
    seen={}
    for _,name,text,dictionary,cap,status,error,result,dispatch in rows:
        data,dict_bytes,logical=map(from_hex,(text,dictionary,result))
        actual,body=vi(data)
        require(actual==(None if cap=='-' else int(cap)),'capacity '+name)
        kind='ok'
        if actual is None:kind='prefix-error'
        elif actual>1<<20:kind='limit'
        elif name in expected:kind='codec-error'
        require(kind==status and expected.get(name,0)==int(error),'case '+name)
        require(int(dispatch)==(12 if kind in ('ok','prefix-error')else 0),'dispatch')
        require((kind=='ok' and len(logical)<=actual)or(kind!='ok'and not logical),'output '+name)
        if name.startswith('legacy-'):
            i=int(name.split('-')[-1])
            magic=0x1eb52ffd if i==1 else 0xfd2fb520+i
            require(pack('<I',magic) in body and logical==(b'ABCabcABC'if 'mixed' in name else b'abc'),
                    'legacy frame')
        if name in ('trained','trained-absent','trained-id-changed'):
            ident=header(body)['id']
            require(ident and (int.from_bytes(dict_bytes[4:8],'little')==ident)==(name=='trained'),
                    'trained dictionary')
        if name.startswith('raw-dict'):
            require(header(body)['id']==0,'raw dictionary flag')
        if name in ('no-size','window-log31','window-log32'):
            h=header(body)
            require(h['content'] is None and (name=='no-size' or int(name[-2:])==h['window_log']),
                    'window controls')
        count[status]+=1
        seen[name]=(actual,body,logical)
    require(len(seen)==55 and set(expected).issubset(seen) and
            count=={'prefix-error':3,'limit':2,'codec-error':18,'ok':32},'case totals')
    require(seen['one']==seen['fifth-high']==seen['overlong'],'varint truncation')
    require(seen['more-space'][2]==seen['one'][2]==b'abc'and seen['more-space'][0]==9,'actual size')
    require(seen['multi'][2]==seen['skippable'][2]==b'abcXYZXYZ','multiple')
    require(seen['max-u32'][0]==L32 and seen['at-guard'][0]==1<<20,'guard')
    return dict(outcomes=dict(count),error_codes=failures,dispatches=sum(int(row[-1])for row in rows))


def fixtures():
    data=(HERE/'cases.txt').read_bytes()
    expected=(HERE/'expected.txt').read_bytes()
    cross=(HERE/'logs/cross.log').read_bytes()
    require((digest(data),digest(expected),digest(cross))==(CASES,OUTPUT,CROSS),'fixture hashes')
    lines=data.splitlines(keepends=True)
    require(b''.join(x for x in lines if x.startswith(b'sst '))==expected,'positive vectors')
    require(b''.join(x for x in lines if x.startswith(b'point '))==cross,'cross-codec point reads')
    rows=[x.decode().split()for x in lines]
    blocks,points={},set()
    sizes,cases=[],[]
    for row in rows:
        if row[0] in ('dictionary','sst'):
            v,t,d,cap,body=frame(row)
            negative(row)
            blocks[v,t,d]=(cap,body)
        elif row[0]=='point':
            v,t,d,i,cap,n,body=map(int,row[1:])
            require(blocks[v,t,d]==(cap,body)and i in (0,1)and n==128*d,'point trace')
            points.add((v,t,d,i))
        elif row[0]=='sizes':
            sizes.append(list(map(int,row[1:])))
        else:
            require(row[0]=='case','case record')
            cases.append(row)
    require(len(blocks)==24 and len(points)==48 and len(rows)==151,'native coverage')
    require(len(sizes)==24 and sizes[-1][0]==1<<20 and all(x[1:]==[4,48]for x in sizes),'matrix')
    total=sum(n*r for n,_,r in sizes)
    require(total==92878848,'matrix bytes')
    checks=controls(cases)
    return dict(blocks=len(blocks),point_reads=len(points),matrix_bytes=total,
                matrix_reads=sum(x[2]for x in sizes),native=checks,checksum_rejections=3*len(blocks))
