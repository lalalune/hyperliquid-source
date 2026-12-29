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
# Table, sleep site, outer and inner resume sites, duration error, timer and drops.
layouts = {
 0x15d5cb0:(0x4699e8,0x64012b8,0x6401288,0x64012d0,0x6400e90,0x15df190,0x15ddc80,0x15e00c0),
 0x15ebbe0:(0x46a000,0x6401d68,0x6401d38,0x6401d80,0x6401bd8,0x15f5af0,0x15f4060,0x15f6aa0),
 0x2a90a50:(0x603368,0x64471c0,0x6447110,0x64471d8,0x6445c40,0x2abc7e0,0x2a9e950,0x2ac0e00),
 0x2c7f360:(0x60af90,0x644dc28,0x644db98,0x644dc40,0x644b108,0x2ca0790,0x2c8b730,0x2ca4700)}
def helper(pc,group,off,size):
    path = HERE.parents[1]/('RE-002-node115-tokio-'+group+'-link')/'linked-code.bin'
    assert fdes[pc][0] == size and path.read_bytes()[off:off+size] == im.read(pc,size)

assert (rel[0x64e13a0],rel[0x64e0858]) == (0x5cf2150,0x5cf2d30)
helper(0x5cf2150,'semaphore',4580,409)
helper(0x5cf2d30,'driver',11946,703)
old = bytes.fromhex((HERE.parents[1]/'RE-012-node115-listen-bind/rebuilt.hex').read_text(encoding="utf-8"))
for at in (3721,8104):
    assert place.sha(old[at:at+953])=='955adf10ec6994e89137988753511d8452e644d35b7f4c99bf774cee017337bf'
for pc,(runtime,sleep,wait) in zip(layouts,[(2354,768,990),(2678,1104,1326),
                                            (7361,1824,2046),(7685,2160,2669)],strict=True):
    t,s,w=layouts[pc][-3:]
    helper(t,'runtime-drops',runtime,136)
    helper(s,'delay-drops',sleep,96)
    helper(w,'delay-drops',wait,114)

def compare(directory):
    obj=build(directory,'loops','2024')
    _,symbol,sec,src=key.select([obj],'loops5delay28',0)
    assert len(src)==955
    parent=json.loads((HERE.parent/"observer-delay/results.json").read_text(encoding="utf-8"))["records"][0]
    _,_,caller,body=key.select([obj],"loops5erase28",0)
    assert body.hex()==parent["compiler"]
    assert any(at==77 and sym[1]==sec for at,k,a,sym in obj.rela(caller))
    assert place.link(body,parent["start"],parent["fields"])==im.read(0x15d6e00,225)
    calls=list(obj.rela(sec))
    names=['.rodata.','.rodata.','anon','start','drive','drop_slow','drop_slow',
           'release_timer']+['anon','resumed_panic','anon','resumed']*2+[
           'TryFromFloatSecsError','anon','anon','panic_fmt','release_timer',
           'panic_in_cleanup','..Waiting','..wait..','_Unwind_Resume',
           'panic_in_cleanup','panic_in_cleanup']
    rows,blob=[],bytearray()
    for pc,(table,site,outer,inner,error,timer,sleep,wait) in layouts.items():
        for va,line,col in [(site,75,5),(outer,63,46),(inner,74,57),(error,962,23)]:
            path = (b'/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/core/src/time.rs'
                    if va==error else b'base/src/lu.rs')
            assert im.read(rel[va],len(path))==path
            assert im.read(va+8,16)==struct.pack('<QII',len(path),line,col)
        addresses=[table,table,site,0x64e13a0,0x64e0858,*place.HANDLE,timer,
                   outer,0x64e1360,outer,0x64e1368,inner,0x64e1360,inner,0x64e1368,
                   0x64e13a8,0x43b857,error,0x64df6b8,timer,0x64df4c0,sleep,wait,
                   0x63f0a50,0x64df4c0,0x64df4c0]
        fields,records=[],[]
        for i,((at,k,a,sym),va,name) in enumerate(zip(calls,addresses,names,strict=True)):
            assert name in sym[0] and a==(12 if i==1 else -4)
            assert k==(9 if va>=0x64d0000 else 2 if name in ('anon','.rodata.') else 4)
            assert src[at:at+4]==bytes(4)
            if k==9:
                assert rel[va] in fdes
            if i==17:
                assert im.read(va,sym[3])==obj.data[sym[1]][sym[2]:sym[2]+sym[3]]
            fields.append((at,va+a))
            records.append([at,k,a,sym[0],va,rel.get(va)])
        jt=calls[0][3][1]
        assert obj.data[jt]==bytes(32) and calls[1][3][1]==jt
        entries=[]
        for off,(at,k,a,sym) in zip(range(0,32,4),obj.rela(jt),strict=True):
            assert off==at and k==2 and sym[1]==sec
            entries.append(pc+a-table-at)
        packed=struct.pack('<8i',*entries)
        assert packed==im.read(table,32)
        assert packed[16:]+packed[:16]!=packed
        swapped=fields.copy()
        for i in (3,4):
            swapped[i]=(fields[i][0],fields[7-i][1])
        row=dict(start=pc,end=pc+955,symbol=symbol,target_body_sha256=place.sha(im.read(pc,955)))
        result,linked=place.compare(data,fdes,src,row,[fields,swapped])
        assert result['hits']==[(hex(pc),0)]
        result.update(label='LU nonzero delay poll '+hex(pc),dependency=None,
                      size=955,offset=len(blob),compiler=src.hex(),relocations=records,
                      table=table,table_hex=packed.hex(),trials=len(result['trials']))
        rows.append(result)
        blob.extend(linked)
    return rows,blob

a,b=[compare(d) for d in sys.argv[1:]]
assert a==b
(HERE/'placed.hex').write_text(a[1].hex()+'\n', encoding="utf-8")
(HERE/'results.json').write_text(json.dumps(dict(target=place.SHA,records=a[0]),indent=1)+'\n', encoding="utf-8")
