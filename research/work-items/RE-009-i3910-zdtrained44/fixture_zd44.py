"""Parse synthetic tables without calling RocksDB or Zstd."""
from collections import Counter
from dataclasses import replace
from struct import pack,unpack_from
import sys
from trace_zd44 import G, H, require, digest

D=H.parent/'RE-009-i3910-dicttable44'
sys.path.insert(0,str(D))
import fixtures44 as f

MAGIC=bytes.fromhex('37a430ec')


def num(data,p,n):
    require(p+n<=len(data),'integer extent')
    return int.from_bytes(data[p:p+n],'little')


def frame(z):
    """These specific single-segment frames have one final block."""
    require(z[:4]==bytes.fromhex('28b52ffd') and z[4]&0x38==0x20,'Zstd header')
    width=(0,1,2,4)[z[4]&3]
    did=num(z,5,width)
    p=5+width
    size=1<<(z[4]>>6)
    cap=num(z,p,size)+(256 if size==2 else 0)
    p+=size
    block=num(z,p,3)
    require(block&7 in (1,5),'single final raw or compressed block')
    end=p+3+(block>>3)+(4 if z[4]&4 else 0)
    require(end<=len(z),'block and checksum extent')
    return did,cap,end


def codec():
    d,z,plain=[(G/x).read_bytes() for x in ('dictionary.bin','frame.bin','expected.bin')]
    require(len(d)==512 and d[:4]==MAGIC and frame(z)==(952913033,len(plain),len(z)) and
            len(plain)==70 and len(z)==51 and num(d,4,4)==952913033, 'reference ID')
    lines=[line.split() for line in (G/'dictionary.tsv').read_text().splitlines()]
    require([v[:2] for v in lines]==[['trained',k] for k in ('huf','of','ml','ll','meta')],'entropy order')
    require(list(map(int,lines[0][2:6]))==[8,34,11,256] and d[8]==33,'Huffman header')
    weights=bytes.fromhex(lines[0][6])
    require(len(weights)==256 and sum(1<<(x-1) for x in weights if x)==2048,'Huffman mass')
    for ix,start,n,log,top in [(1,42,12,8,17),(2,54,31,9,52),(3,85,22,9,35)]:
        head=list(map(int,lines[ix][2:]))
        require(head[:4]==[start,n,log,top] and len(head[4:])==top+1 and
                (d[start]&15)+5==log and sum(map(abs,head[4:]))==1<<log,'FSE mass')
    require(list(map(int,lines[-1][2:]))==[512,952913033,119,393,1,4,8] and
            d[107:119]==pack('<III',1,4,8),'repeats')
    lit=num(z,13,3)
    require(lit&15==3 and z[16+(lit>>14):38]==bytes([3,252]) and z[4]&4,'all four tables')
    outcomes,rows=Counter(),{}
    events=(G/'events.log').read_text().splitlines()
    for line in (G/'cases.txt').read_text().splitlines():
        key,name,raw,history,cap,result,err,out,reserved=line.split()
        cap,err=int(cap),int(err)
        require((key,reserved)==('case','0') and name not in rows,'case format')
        raw,history,out=[b'' if a=='-' else bytes.fromhex(a) for a in (raw,history,out)]
        limit,p=f.vi(raw,0)
        data=raw[p:]
        idn,size,used=frame(data)
        count=2 if name=='concat' else 1
        require(data==data[:used]*count and limit==cap==size*count,'framing '+name)
        require(result==('codec-error' if err else 'ok') and len(out)==(0 if err else cap),'status '+name)
        require(f'{name} id {idn} bytes {len(data)} dict {len(history)} cap {cap} error {err} output {len(out)}'
                in events,'native log '+name)
        outcomes[err]+=1
        rows[name]=(data,history,out,err)
    require(outcomes=={0:14,20:1,22:1,30:19,32:2} and len(events)==len(rows)+2,'codec totals')
    require(rows['all-tables']==(z,d,plain,0) and rows['concat']==(z*2,d,plain*2,0),'main cases')
    def patch(at,n): return d[:at]+pack('<I',n)+d[at+4:]
    for number,width in [(0,0),(115,1),(4660,2),(305419896,4)]:
        data,h,out,err=rows['id-'+str(number)]
        require((frame(data)[0],data[4]&3,h,out,err)==(number,(0,1,2,4).index(width),patch(4,number),plain,0),
                'ID widths')
    require(rows['required']==(z,b'',b'',32) and rows['wrong-id']==(z,patch(4,952913032),b'',32),'ID controls')
    noid=rows['no-id'][0]
    require(frame(noid)[0]==0 and rows['no-id']==(noid,d,plain,0) and
            rows['no-id-changed']==(noid,patch(4,115),plain,0) and
            rows['no-id-absent']==(noid,b'',b'',30) and rows['no-id-raw']==(noid,d[119:],b'',30),'no ID')
    uses=rows['content'][0]
    require(rows['content']==(uses,d,d[119:],0) and
            rows['content-corrupt']==(uses,d[:-1]+bytes([d[-1]^1]),b'',22) and
            rows['history-truncated']==(uses,d[:-1],b'',20),'history controls')
    scalar=rows['independent-frame'][0]
    def test(name,history,err):
        require(rows[name]==(scalar,history,b'' if err else b'ok',err),name)
    test('independent-frame',d,0)
    test('seven-byte-magic',d[:7],0)
    test('eight-byte-magic',d[:8],30)
    for role,at in [('huf',8),('of',42),('ml',54),('ll',85)]:
        test(role+'-invalid',d[:at]+bytes([0 if at==8 else 255])+d[at+1:],30)
        test(role+'-incomplete',d[:at+1],30)
    test('rep-incomplete',d[:118],30)
    test('rep-no-content',d[:119],30)
    for i in range(3):
        for name,n,error in [('zero',0,30),('last',393,0),('over',394,30)]:
            test(f'rep{i}-{name}',patch(107+4*i,n),error)
    return dict(outcomes=dict(outcomes), dictionary_id=num(d,4,4), sequence_mode=z[37], repeats=[1,4,8])


def rows(file):
    for line in (G/file).read_text().splitlines():
        mode,v,t,off,n,sst,raw,d=line.split()
        yield f.Row(mode,int(v),int(t),(int(off),int(n)),bytes.fromhex(sst),
                    bytes.fromhex(raw),bytes.fromhex(d))


def logical(v,i):
    k=f'acct-{1000+i}'.encode()
    val=bytes(36+(13*j+5*v)%79 for j in range(180+17*v))+f'a{i%3} sample {i}'.encode()
    return bytes([0,len(k)+8,128|(len(val)&127),len(val)>>7])+k+pack('<Q',1)+val+pack('<II',0,1)


def table(r,trainer,log):
    data,v,tag=r.sst,r.v,r.tag
    total=32 if trainer else 1
    require(r.plain==(logical(v,0) if trainer else f.logical(v)) and r.name=='sst','first block')
    if v:
        require(data[-12:]==pack('<IQ',v,0x88e241b785f4cff7),'footer magic')
        length,kind,handles=53,data[-53],data[-52:-12]
    else:
        require(data[-8:]==pack('<Q',0xdb4775248b80fb57),'legacy magic')
        length,kind,handles=48,1,data[-48:-8]
    require(kind==max(1,min(v,4)),'checksum type')
    meta,p=f.handle(handles,0,False)
    index,p=f.handle(handles,p,False)
    require(not any(handles[p:]) and sum(meta)+5+length==len(data),'footer layout')

    def read(h,t=0):
        body,actual,stored=f.parts(data,h)
        require(actual==t and f.checksum(kind,body,t)==stored,'trailer')
        require(f.checksum(kind,body,t^1)!=stored,'wrong trailer type')
        return body

    directory=f.entries(read(meta),meta[0])
    require(directory.keys()=={f.DICT,f.PROP},'named blocks')
    dh,ph=[f.handle(directory[k][0])[0] for k in (f.DICT,f.PROP)]
    require(sum(index)+5==dh[0] and sum(dh)+5==ph[0] and sum(ph)+5==meta[0],'block extents')
    d=read(dh)
    require(d==r.history and d[:4]==MAGIC and len(d)==512,'dictionary')
    did=num(d,4,4)
    props={k:val for k,(val,_) in f.entries(read(ph),ph[0]).items()}
    require(props[b'rocksdb.creating.host.identity']==b'synthetic-sst-host-000115' and
            props[f.SEQ]==bytes(8) and props[b'rocksdb.compression']==f.NAMES[tag],'metadata')
    require(props[b'rocksdb.num.data.blocks']==bytes([total]) and
            props[b'rocksdb.num.entries']==bytes([32 if trainer else 2]) and
            f.vi(props[b'rocksdb.data.size'],0)[0]==index[0],'counts')
    co=props[b'rocksdb.compression_options']
    require(all(x in co for x in (b'max_dict_bytes=512;',b'zstd_max_train_bytes=16384;',
            f'use_zstd_dict_trainer={int(trainer)};'.encode())),'writer choices')
    idx=read(index)
    require(num(idx,len(idx)-4,4)==total,'restart count')
    end=len(idx)-4*(total+1)
    offsets=unpack_from(f'<{total}I',idx,end)+(end,)
    require(offsets[0]==0,'first index restart')
    here=0
    for i in range(total):
        entry=idx[offsets[i]:offsets[i+1]]
        share,p=f.vi(entry,0)
        size,p=f.vi(entry,p)
        if v<4:
            n,p=f.vi(entry,p)
            require(p+size+n==len(entry),'handle length')
        key=(f'acct-{i+1000}'.encode() if trainer else b'acct-z')+(pack('<Q',1) if v<3 else b'')
        # IndexBuilder may shorten the key when advancing from 1009 to 1010 etc.
        if trainer and i%10==9:
            key=f'acct-{(i+1001)//10}'.encode()+(pack('<Q',0xffffffffffffff16) if v<3 else b'')
        require(share==0 and entry[p:p+size]==key,'index separator')
        h,_=f.handle(entry[p+size:])
        require(h[0]==here and (i or h==r.data),'absolute handle')
        block=read(h,tag)
        cap,p=f.vi(block,0)
        require(cap==len(logical(v,i) if trainer else r.plain),'RocksDB size')
        require(did and frame(block[p:])==(did,cap,len(block)-p),'full ID frame')
        here+=len(block)+5
    require(here==index[0],'contiguous data region')
    pattern=f'file {int(trainer)} {v} {tag} {len(data)} {r.data[1]} {dh[0]} {dh[1]} '
    line,=[x for x in log if x.startswith(pattern)]
    header=int(line.split()[8])
    require(line==pattern+f'{header} {did} {len(r.plain)} {index[0]} {meta[0]} {kind}','table trace')
    require(20<header<len(d) and all(0<x<=512-header for x in unpack_from('<III',d,header-12)),
            'nonempty content and repeats')
    if not trainer:
        require(f'read {v} {tag} 512 0 0:0:0 0:0:0 0:0:0' in log and
                f'read {v} {tag} 512 1 1:1:0 1:1:1 1:1:2' in log,'cache contrast')
    return dict(header=header,dictionary=dh,dictionary_id=did,first=r.data,index=index,
                properties=ph,metaindex=meta,checksum=kind,bytes=len(data),blocks=total,sha256=digest(data))


def tables():
    log=(G/'native.log').read_text().splitlines()
    require(all(log.count(text)==12 for text in ('finalize 512 1 512 3 0','writer 1 0 0 0',
        'nested 512 24 512 3 0','train 512 32 512','writer 32 0 8 1')),'nested compression')
    require('layout 544 545 552 600 48 4 12 16 20 40' in log and
            'defaults 1 255 32767 0 0 1 1' in log,'native defaults')
    counter=(G/'counter.log').read_text().splitlines()
    require(counter[-4:]==['nested 512 24 512 3 0','train 512 32 512','flat 40 0','CDict writer'],
            'failed flat counts')
    controls,files,reference={}, {}, {}
    for kind,name in [('finalize','fixtures.txt'),('train','trained.txt')]:
        for row in rows(name):
            key=(kind,row.v,row.tag)
            require(key not in reference,'duplicate SST')
            reference[key]=row
            files[key]=table(row,kind=='train',log)
    require(files.keys()=={(k,v,t) for k in ('finalize','train') for v in range(6)
                           for t in (7,64)},'positive matrix')
    for row in rows('negative.txt'):
        kind,mode=row.name.split('-')
        key=(kind,row.v,row.tag)
        rec=files[key]
        parent=reference[key]
        require((row.data,row.plain,row.history)==(parent.data,parent.plain,parent.history),'control fields')
        off,n=rec['dictionary']
        d=bytearray(row.history)
        if mode=='magic': d[0]^=1
        elif mode=='id': d[4]^=1
        elif mode=='huf': d[8]=0
        else:
            require(mode=='rep','unknown control')
            pos=rec['header']-12
            d[pos:pos+4]=bytes(4)
        tail=off+n+5
        ck=f.checksum(rec['checksum'],bytes(d),0)
        require(row.sst==parent.sst[:off]+d+pack('<BI',0,ck)+parent.sst[tail:] and
                ck!=num(parent.sst,tail-4,4),'mutation and checksum')
        err=32 if mode in ('magic','id') else 30
        require(f'mutation {row.name} {row.v} {row.tag} {err}' in log,'native rejection')
        controls[(row.name,row.v,row.tag)]=err
    require(controls.keys()=={(k+'-'+m,v,t) for k in ('train','finalize') for m in ('magic','id','huf','rep')
                              for v,t in ((0,7),(5,64))},'negative matrix')
    # Reject a changed frame ID even when its block checksum is correct.
    selected=reference[('train',5,7)]
    size=selected.data[1]
    changed=bytearray(selected.sst)
    _,p=f.vi(changed,0)
    changed[p+5]^=1
    broken=replace(selected,sst=bytes(changed))
    changed[size+1:size+5]=pack('<I',f.checksum(4,bytes(changed[:size]),7))
    for row,expected in [(broken,'trailer'),(replace(selected,sst=bytes(changed)),'full ID frame')]:
        try:
            table(row,True,log)
        except ValueError as error:
            require(str(error)==expected,'wrong rejection '+str(error))
        else:
            raise ValueError('changed frame accepted')
    return dict(tables={f'{k}-{v}-{t}':r for (k,v,t),r in files.items()},
                controls=Counter(controls.values()),blocks=sum(x['blocks'] for x in files.values()),
                bytes=sum(x['bytes'] for x in files.values()))
