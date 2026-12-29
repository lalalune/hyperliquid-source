"""Check complete delay functions, both jump tables and timer callees."""
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
base = runpy.run_path(str(HERE.parents[1]/'RE-012-node115-registry-keys/getter-placement/replay.py'))
key, place = base['key'], base['place']

def build(directory, stem, edition):
    deps = Path(directory)/'release/deps'
    lib, = deps.glob('libtokio-*.rlib')
    out = deps.parent/(stem+'.o')
    subprocess.run(['rustc','+1.95.0',f'--edition={edition}','-O','--emit=obj','--crate-type=lib',
                    '-L',f'dependency={deps}','--extern',f'tokio={lib}',HERE/(stem+'.rs'),
                    '-o',out],check=True)
    print(directory,stem,place.sha(lib.read_bytes()),place.sha(out.read_bytes()))
    return key.Object(out)


data,fdes,rel = place.image()
im = key.image()
print('RE-012 #3911',place.SHA,sys.version.split()[0])
pc=0x5a2f760
old=bytes.fromhex((HERE.parents[1]/'RE-012-node115-listen-bind/rebuilt.hex').read_text(encoding="utf-8"))
assert place.sha(old[273:1045])=='dc70dce9dfbf58344d00bc18d0d2956d619ec71eb1131ada8fae270e64da6a37'
for call in (0x5a2f59e,0x5a5fd20):
    assert im.read(call,5)==b'\xe8'+struct.pack('<i',pc-call-5)
    print(hex(call),im.read(call,7).hex())
assert im.read(0x454ea0,16)==struct.pack('<dd',1.,1.)
assert im.read(0x4592b0,8)==struct.pack('<d',1.)
for at in (0x64b81a8,0x64b81c0,0x64b6f80,0x64b8130):
    n,line,col=struct.unpack('<QII',im.read(at+8,16))
    print(hex(at),im.read(rel[at],n),line,col)
def helper(pc,group,off,size):
    path = HERE.parents[1]/('RE-002-node115-tokio-'+group+'-link')/'linked-code.bin'
    assert fdes[pc][0] == size and path.read_bytes()[off:off+size] == im.read(pc,size)

assert (rel[0x64e13a0],rel[0x64e0858]) == (0x5cf2150,0x5cf2d30)
helper(0x5cf2150,'semaphore',4580,409)
helper(0x5cf2d30,'driver',11946,703)
helper(0x5a52490,'runtime-drops',10329,136)
helper(0x5a423a0,'delay-drops',4367,96)
helper(0x5a55e70,'delay-drops',4876,114)
for at,line,col in [(0x64b81a8,75,5),(0x64b81c0,74,57),(0x64b8130,63,46),(0x64b6f80,962,23)]:
    path=(b'base/src/lu.rs' if line!=962 else
          b'/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/core/src/time.rs')
    assert im.read(rel[at],len(path))==path
    assert im.read(at+8,16)==struct.pack('<QII',len(path),line,col)

def compare(directory):
    obj=build(directory,'inner','2024')
    inner=key.select([obj],'inner4wait28',0)
    outer=key.select([obj],'inner5delay28',0)
    assert list(obj.rela(outer[2]))[1][3][1]==inner[2]
    rows,blob=[],bytearray()
    for fn,start,size,table,site,drop in [
            (inner,pc,784,0x938f64,0x64b81c0,0x5a423a0),
            (outer,0x5a2f550,273,0x938f54,0x64b8130,0x5a55e70)]:
        _,symbol,sec,src=fn
        direct=start==pc
        names=['.rodata.']+(['anon','start','drive'] if direct else ['inner4wait28'])
        names+=['drop_slow','drop_slow','release_timer','anon','resumed_panic','anon','resumed']
        if direct:
            names+=['TryFromFloatSecsError','anon','anon','panic_fmt']
        names+=['release_timer','panic_in_cleanup','_Unwind_Resume',
                '..Waiting' if direct else '..wait..','_Unwind_Resume','panic_in_cleanup']
        addrs=[table]+([0x64b81a8,0x64e13a0,0x64e0858] if direct else [pc])
        addrs+=[*place.HANDLE,0x5a52490,site,0x64e1360,site,0x64e1368]
        if direct:
            addrs+=[0x64e13a8,0x43b857,0x64b6f80,0x64df6b8]
        addrs+=[0x5a52490,0x64df4c0,0x63f0a50,drop,0x63f0a50,0x64df4c0]
        fields,records=[],[]
        calls=list(obj.rela(sec))
        for (at,k,a,sym),va,name in zip(calls,addrs,names,strict=True):
            assert name in sym[0] and a==-4 and src[at:at+4]==bytes(4)
            assert k==(9 if va>=0x64d0000 else 2 if name in ('anon','.rodata.') else 4)
            if k==9:
                assert rel[va] in fdes
            if va==0x43b857:
                assert im.read(va,sym[3])==obj.data[sym[1]][sym[2]:sym[2]+sym[3]]
            fields.append((at,va+a))
            records.append([at,k,a,sym[0],va,rel.get(va)])
        jt=calls[0][3][1]
        assert obj.data[jt]==bytes(16)
        entries=[]
        for off,(at,k,a,sym) in zip(range(0,16,4),obj.rela(jt),strict=True):
            assert off==at and k==2 and sym[1]==sec
            entries.append(start+a-table-at)
        packed=struct.pack('<4i',*entries)
        assert packed==im.read(table,16) and packed!=im.read(0x938f54+0x938f64-table,16)
        wrong=fields.copy()
        j=2 if direct else 1
        wrong[j]=(fields[j][0],0x64e0858-4 if direct else start-4)
        row=dict(start=start,end=start+size,symbol=symbol,target_body_sha256=place.sha(im.read(start,size)))
        result,linked=place.compare(data,fdes,src,row,[fields,wrong])
        assert result['hits']==[(hex(start),0)]
        if not direct:
            assert src==old[:273]
        result.update(label='Listener delay '+hex(start),dependency=None,size=size,
                      offset=len(blob),compiler=src.hex(),relocations=records,
                      table=table,table_hex=packed.hex(),trials=len(result['trials']))
        rows.append(result)
        blob.extend(linked)
    return rows,blob

a,b=[compare(d) for d in sys.argv[1:]]
assert a==b
(HERE/'placed.hex').write_text(a[1].hex()+'\n', encoding="utf-8")
(HERE/'results.json').write_text(json.dumps(dict(target=place.SHA,records=a[0]),indent=1)+'\n', encoding="utf-8")
