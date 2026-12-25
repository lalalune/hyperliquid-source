"""RE-010 #3925. Compiler sections and behavior on the forward creation edge. MIT."""
from collections import Counter
from io import BytesIO
import json
import os
import subprocess
import tempfile
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile
from trace import CALLS, SHA, Forward, digest, require, x

HERE = Path(__file__).resolve().parent
SCRATCH = Path('work/i3925-step2-b')
TARGET = 'x86_64-unknown-linux-gnu'
INSERT_LENGTH = 1018
BASE = '847db11145576bce72a6d590773ac9ff9b2f2e98'
ADDRESSES = dict(key=0x47177c0, rows=0x4717bc0, hash=0x4717440, find=0x3ee6c20, get=0x4716880)
ROLES = dict(key=['hash','find'], rows=['insert','entry_loc','bounds'], hash=['write'],
             get=['hash','find','map_loc','bounds'],
             find=['step_loc','overflow','bucket_loc','overflow','core_loc','bounds','group_loc','overflow'])
# Corresponding source and target panic sites. Hashbrown source revisions differ.
LOCATIONS = {
    'map_loc': (0x6493b30, 'src/map.rs', 762,762,26),
    'entry_loc': (0x6493b60, 'src/map/core/entry.rs', 202,202,26),
    'core_loc': (0x647a850, 'src/map/core.rs', 59,59,35),
    'step_loc': (0x647a958, 'src/raw/mod.rs', 91,89,9),
    'bucket_loc': (0x647a970, 'src/raw/mod.rs', 1919,1886,29),
    'group_loc': (0x647a940, 'src/raw/mod.rs', 90,88,9),
}


def read(im,a,n):
    at=im.offset(a)
    return im.blob[at:at+n]


def body(im,a):
    _,end=im.exact_fde(a)
    return read(im,a,end-a)


def targets(im):
    prior=json.loads((HERE/'prior.json').read_text())
    assert {r['start'] for r in prior} == {*ADDRESSES.values(),0x366a620,0x3ec6a20}
    for r in prior:
        a=r['start']
        data=body(im,a)
        src=r['source']
        off=src['offset']
        assert src['length']==len(data)==r['end']-a
        assert digest(data)==r['target_body_sha256']==src['body_sha256']
        assert Path(src['path']).read_bytes()[off:off+len(data)]==data
    assert len(body(im,0x3ec6a20))==INSERT_LENGTH
    old=json.loads(Path('research/work-items/RE-010-i3925-vaults-create-row/records.json').read_text())
    for name,n in [('key',154),('hash',355),('rows',136)]:
        ref=old['helpers'][name]
        assert (ref['target'],ref['source_size'])==(ADDRESSES[name],n)
        assert ref['target_sha256']==digest(body(im,ref['target']))
    # Resolve call destinations from the caller and disjoint FDEs.
    edges={}
    for a in [0x366a620,0x4717a10,0x47175b0,0x47172c0,0x3ee6d50]:
        for ins in x.decode_range(im,*im.exact_fde(a)):
            if ins.op=='call':
                edges[ins.va]=ins.target
            if ins.op=='calli' and ins.rip_at is not None:
                edges[ins.va]=ins.a[4]
            if ins.op=='lea' and ins.rip_at is not None:
                edges[ins.va]=ins.b[4]
    dest=dict(key=edges[0x366aa94], rows=edges[0x366aa9e], get=edges[0x366a67b],
              hash=edges[0x4717a7c], find=edges[0x4717aa0], write=edges[0x4717624],
              bounds=edges[0x4717ad7], overflow=edges[0x3ee6e36], insert=0x3ec6a20)
    assert all(dest[k]==v for k,v in ADDRESSES.items())
    assert edges[0x366a781]==dest['hash'] and dest['write']==edges[0x471733b]==0x45927a0
    assert im.relative()[dest['bounds']]==0x1680cbf and im.relative()[dest['overflow']]==0x1681da0
    for k,(a,suffix,_,line,col) in LOCATIONS.items():
        path,l,c=im.location(a,im.relative())
        assert path.endswith(suffix) and (l,c)==(line,col)
        dest[k]=a
    assert [edges[a] for a in [0x3ee6e2f,0x3ee6e52,0x3ee6e5f,0x3ee6e6f]] == [
        dest[k] for k in ('step_loc','bucket_loc','core_loc','group_loc')]
    elf=ELFFile(BytesIO(im.blob))
    dyn=elf.get_section_by_name('.dynsym')
    assert [(kind,dyn.get_symbol(i).name) for a,kind,_,i in im.relocations()
            if a==0x64df508] == [(6,'memcpy')]
    return dest


def objects(folder):
    result={}
    for path in sorted(folder.glob('forward-*.forward.*.rcgu.o')):
        elf=ELFFile(BytesIO(path.read_bytes()))
        sym=elf.get_section_by_name('.symtab')
        for s in sym.iter_symbols():
            if not s['st_size'] or s['st_info']['type']!='STT_FUNC':
                continue
            if not any(t in s.name for t in ('forward3key17','forward4rows17','forward6append17',
                    '4hash17','3get17','4find17','13insert_unique17','5entry17')):
                continue
            sec=elf.get_section(s['st_shndx'])
            assert s['st_value']==0 and s['st_size']==sec.data_size
            rel=elf.get_section_by_name('.rela'+sec.name)
            fields=[]
            for r in rel.iter_relocations() if rel else []:
                target=sym.get_symbol(r['r_info_sym'])
                name=target.name or elf.get_section(target['st_shndx']).name
                fields.append(dict(symbol=name.removeprefix('.text.'),offset=r['r_offset'],
                                   kind=r['r_info_type'],addend=r['r_addend']))
            assert s.name not in result
            result[s.name]=(sec.data(),fields)
    return result


def local(im,a,field):
    o=field['offset']
    return a+o+struct.unpack('<i',read(im,a+o,4))[0]-field['addend']


def linked(folder):
    d=folder/TARGET/'release'
    binary=(d/'forward').read_bytes()
    im=x.Image(binary)
    sym=ELFFile(BytesIO(binary)).get_section_by_name('.symtab')
    syms={s.name:(s['st_value'],s['st_size']) for s in sym.iter_symbols()
          if s['st_info']['type']=='STT_FUNC' and s['st_size']}
    obj=objects(d/'deps')
    def one(t,n=None):
        k,=(k for k in obj if t in k and k in syms and (n is None or syms[k][1]==n))
        return k
    names=dict(key=one('forward3key17'),rows=one('forward4rows17'),get=one('3get17',205),
               append=one('forward6append17'))
    fs=obj[names['key']][1]
    names['hash'],names['find']=(r['symbol'] for r in fs)
    names['insert']=obj[names['rows']][1][0]['symbol']
    assert '4hash17' in names['hash'] and '4find17' in names['find']
    assert '13insert_unique17' in names['insert']
    assert [f['symbol'] for f in obj[names['append']][1][:2]]==[names['key'],names['rows']]
    out={}
    for role,k in names.items():
        a,n=syms[k]
        data,fields=obj[k]
        linked_data=body(im,a)
        assert len(linked_data)==n==len(data)
        # These two larger sections are recorded only for linkage/extent.
        if role=='insert':
            assert n!=INSERT_LENGTH
        for field in fields:
            o=field['offset']
            assert data[o:o+4]==bytes(4) and field['addend']==-4
            dest=local(im,a,field)
            field['local']=hex(dest)
            if field['symbol'] in syms and field['kind']==4:
                assert syms[field['symbol']][0]==dest
        out[role]=dict(symbol=k,va=hex(a),size=n,object=data.hex(),linked=linked_data.hex(),fields=fields)
    assert [f['symbol'] for f in out['get']['fields'][:2]]==[names['hash'],names['find']]
    assert '5write' in out['hash']['fields'][0]['symbol']
    assert all(out[r]['fields'][i]['local']==out[v]['va'] for r,i,v in
               [('key',0,'hash'),('key',1,'find'),('get',0,'hash'),('get',1,'find'),
                ('rows',0,'insert'),('append',0,'key'),('append',1,'rows')])
    for name,roles in ROLES.items():
        for f,role in zip(out[name]['fields'],roles,strict=True):
            f['role']=role
            assert f['kind']==(2 if role in LOCATIONS else 9 if role in ('bounds','overflow') else 4)
            if role in LOCATIONS:
                _,suffix,line,_,col=LOCATIONS[role]
                path,l,c=im.location(int(f['local'],16),im.relative())
                assert path.endswith(suffix) and (l,c)==(line,col)
            if role in ('bounds','overflow'):
                assert ('panic_bounds_check' if role=='bounds' else 'panic_const_add_overflow') in f['symbol']
    return dict(elf_sha256=digest(binary),sections=out)


def place(data,a,fields,dest):
    result=bytearray(data)
    for field in fields:
        o=field['offset']
        struct.pack_into('<i',result,o,dest[field['role']]+field['addend']-a-o)
    return bytes(result)


def exact(im,start,candidate):
    # Require a complete target FDE even if all supplied bytes match a prefix.
    left,right=im.fde(start)
    return left==start and right-start==len(candidate) and candidate==read(im,start,len(candidate))


def compare(im,sections,dest):
    records={}
    for name,a in ADDRESSES.items():
        sec=sections[name]
        data=bytes.fromhex(sec['object'])
        fields=sec['fields']
        t=body(im,a)
        assert len(data)==len(t)
        for f in fields:
            f['destination']=hex(dest[f['role']])
        mask={f['offset']+j for f in fields for j in range(4)}
        assert len(mask)==len(fields)*4
        local_dest={f['role']:int(f['local'],16) for f in fields}
        assert place(data,int(sec['va'],16),fields,local_dest).hex()==sec['linked']
        target=place(data,a,fields,dest)
        assert exact(im,a,target)
        assert not exact(im,a+1,target[1:]) and not exact(im,a,target[:-1])
        mismatches=[i for i,(u,v) in enumerate(zip(data,t)) if u!=v]
        assert set(mismatches)<=mask
        for i in range(len(data)):
            corrupt=bytearray(data)
            corrupt[i]^=1
            assert (place(corrupt,a,fields,dest)==t)==(i in mask)
            corrupt=bytearray(target)
            corrupt[i]^=1
            assert not exact(im,a,corrupt)
        for f in fields:
            # Recompute with one bad binding even when the symbol occurs twice.
            bad=place(target,a,[f],{f['role']:dest[f['role']]+8})
            assert not exact(im,a,bad)
        records[name]=dict(start=hex(a),end=hex(a+len(t)),file_offset=hex(im.offset(a)),
                           target_sha256=digest(t),unplaced_equal=len(t)-len(mismatches),
                           mismatches=mismatches, outside=len(t)-len(mask),placed=target.hex())
        print(f'{name} {a:#x} object {len(t)-len(mismatches)}/{len(t)}, outside {len(t)-len(mask)}, '
              f'{len(fields)} fields, placed {len(t)}/{len(t)}')
    return records


def behavior(im,lines):
    run=Forward(im)
    expected={(n,0,1,0) for n in range(21)}|{(n,1,1,1) for n in range(1,21)}
    expected|={(3,1,l,s) for l in (0,2,3,4,9,15) for s in (0,1)}
    rust={tuple(map(int,s.split()[:4])):s for s in lines}
    assert set(rust)==expected and len(lines)==len(rust)
    cases=[]
    for args,line in rust.items():
        for mode in ['ordinary']+(['full'] if not args[1] else [])+(['deleted'] if args[0] else []):
            record=run.case(args,mode)
            logical=record.pop('logical')
            require(logical==line, f'logical rows {args} {mode}')
            cases.append(dict(**record,logical_sha256=digest(logical.encode())))
    bounds=[run.case((3,1,1,0),fault=f) for f in ('probe','consumer')]
    print(len(lines),'Rust cases,',len(cases),'target projections',dict(Counter(r['mode'] for r in cases)))
    print('bounds',bounds)
    controls=[]
    for va,before,after,args,reason in [
            (0x4717850,216,200,(3,1,1,0),'sret pointer'),
            (0x4717c1c,56,48,(3,1,1,0),'vector pointer'),
            (0x3ee6cc9,48,47,(20,1,1,1),'entry variant'),
            (0x3ec6b77,16,15,(3,0,1,0),'index and mirror'),
            (0x3ec6b6e,57,56,(3,0,1,0),'index and mirror'),
            (0x366aaf1,6,5,(3,1,1,1),'label descriptor'),
            (0x366ab23,60,56,(3,1,1,1),'logical rows'),
            (0x3ec6bde,56,48,(3,0,1,0),'vacant vector'),
            (0x4717bdc,8,0,(3,0,1,0),'vacant vector')]:
        assert read(im,va,1)[0]==before
        try:
            bad=Forward(im,{va:after}).case(args)
            require(bad['logical']==rust[args],'logical rows')
        except ValueError as exc:
            assert str(exc)==reason, str(exc)
            controls.append(dict(va=hex(va),before=before,after=after,args=args,reason=reason))
        else:
            raise ValueError('mutation survived')
    print(len(controls),'target instruction mutations rejected')
    return dict(cases=cases,bounds=bounds,mutations=controls)


def save(name,data):
    raw=(json.dumps(data,indent=1,sort_keys=True)+'\n').encode() if not isinstance(data,bytes) else data
    if '--write' in sys.argv:
        (HERE/name).write_bytes(raw)
    else:
        assert raw==(HERE/name).read_bytes(),name
    print(name,digest(raw))


def build(root):
    env = os.environ.copy()
    env.pop('CARGO_ENCODED_RUSTFLAGS', None)
    env.update(CARGO_INCREMENTAL='0', TMPDIR=str(root.resolve()),
               RUSTFLAGS=f'--remap-path-prefix={Path.cwd()}=/node115')
    options = ['--cfg','expose','--cfg','companion']
    for folder, count in [('private',0),('exposed',2),('first',4),('repeat',4)]:
        out = root/folder
        subprocess.run(['cargo', '+1.95.0', 'rustc', '-q', '--manifest-path',
                        str(HERE.relative_to(Path.cwd())/'Cargo.toml'), '--target-dir', str(out),
                        '--release', '--offline', '--locked', '-j','1','--target',TARGET,
                        '--bin','forward','--','-Csave-temps','--check-cfg','cfg(expose)',
                        '--check-cfg','cfg(companion)', *options[:count]], check=True, env=env)
        binary=out/TARGET/'release/forward'
        assert str(Path.cwd()).encode() not in binary.read_bytes()
        (out/'run.log').write_bytes(subprocess.check_output([binary],env=env))


def main(root):
    assert __debug__
    print(HERE.name,BASE,SHA)
    print('python3 -Bu research/work-items/'+HERE.name+'/verify.py')
    im=x.load_image(expected=SHA)
    dest=targets(im)
    builds={}
    build(root)
    log=(root/'first/run.log').read_bytes()
    for folder in ('private','exposed','first','repeat'):
        report=linked(root/folder)
        s=report['sections']
        print(folder,report['elf_sha256'],'key',s['key']['size'],'hash',s['hash']['size'])
        assert log==(root/folder/'run.log').read_bytes()
        builds[folder]=report
    assert (root/'first'/TARGET/'release/forward').read_bytes()==(root/'repeat'/TARGET/'release/forward').read_bytes()
    assert builds.pop('repeat')==builds['first']
    s=builds['first']['sections']
    old=builds['private']['sections']
    mid=builds['exposed']['sections']
    assert [old['key']['size'],old['hash']['size'],mid['key']['size'],mid['hash']['size']]==[154,355,157,355]
    assert mid['key']['object']==s['key']['object'] and mid['hash']['object']==old['hash']['object']
    key=bytes.fromhex(s['key']['object'])
    assert key[:142]+key[145:]==bytes.fromhex(old['key']['object'])
    assert key[142:145].hex()=='4889d8'
    assert bytes.fromhex(s['hash']['object'])[108:113].hex()=='ba14000000'
    assert s['insert']['size']==515 and '6insert17' in s['insert']['fields'][0]['symbol']
    print('insert_unique',s['insert']['size'],'vs',INSERT_LENGTH,'extent mismatch')
    records=compare(im,s,dest)
    print('shift, truncation, +8 field shifts and per-byte bit controls passed')
    raw={}
    for a in (0x366a620,*CALLS,0x4716880,0x4717440):
        b=body(im,a)
        raw[hex(a)]=dict(end=hex(a+len(b)),file_offset=hex(im.offset(a)),sha256=digest(b),
                         instructions=len(x.decode_range(im,*im.exact_fde(a))))
    save('records.json',dict(target=SHA,base=BASE,builds=builds,placements=records,
                             locations=LOCATIONS,extents=raw))
    save('rust.log',log)
    save('traces.json',behavior(im,log.decode().splitlines()))
    print('PASS, zero new windows or gates')


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('assertions required')
    SCRATCH.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=SCRATCH) as d:
        main(Path(d))
