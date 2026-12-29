"""Place the complete shared observer initializer with both boxed submissions."""
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
base = runpy.run_path(str(HERE.parents[1]/'RE-012-node115-registry-keys/getter-placement/replay.py'))
key, place = base['key'], base['place']

def build(directory, source=HERE/'observer.rs'):
    deps = Path(directory)/'release/deps'
    lib, = deps.glob('libtikv_jemallocator-*.rlib')
    out = deps.parent/(source.stem+'.o')
    subprocess.run(['rustc','+1.95.0','--edition=2021','--crate-type=lib','-O',
                    '--emit=obj','-L',f'dependency={deps}','--extern',
                    f'tikv_jemallocator={lib}',source,'-o',out],check=True)
    print(directory, place.sha(lib.read_bytes()), place.sha(out.read_bytes()))
    return key.Object(out)


def literal(obj, sym, n):
    _, sec, off, _, _ = sym
    return obj.data[sec][off:off+n]


def compare(obj, data, fdes, rel, im):
    pc = rel[0x6401220]
    assert pc == 0x15d2fb0 and fdes[pc][0] == 535
    _, name, sec, src = key.select([obj], 'Once9call_once', 0)
    refs = list(obj.rela(sec))
    for r, va, n in [(0,0x45a024,4),(10,0x45a174,4),(3,0x439955,5)]:
        assert literal(obj,refs[r][3],n) == im.read(va,n)
    for r, va, dest, n in [(1,0x6401498,0x469c28,24),(20,0x6401228,0x44e31f,76)]:
        section = refs[r][3][1]
        assert obj.data[section] == im.read(va,len(obj.data[section]))
        (at,k,a,s), = obj.rela(section)
        assert (at,k,a,rel[va]) == (0,1,0,dest)
        assert literal(obj,s,n) == im.read(dest,n)
    table = refs[7][3][1]
    assert obj.data[table] == im.read(0x64014a8,32) == struct.pack('<4Q',0,168,8,0)
    drop, poll = list(obj.rela(table))
    assert drop[:3] == (0,1,0) and poll[:3] == (24,1,0)
    assert drop[3][1] == refs[22][3][1] and 'observer' in poll[3][1]
    assert (rel[0x64014a8],rel[0x64014c0]) == (0x15d9ca0,0x15d6e00)
    for i,j in [(1,11),(3,12),(7,16)]:
        assert refs[i][3] == refs[j][3]
    got = {**key.GOT,0x64df6e8:('format_inner',0x141e3a0)}
    common = [0x439955,0x64df6e8,0x64df480,0x64df508,0x64014a8,0x15d6730,0x64df4a0]
    targets = [0x45a024,0x6401498,0x15ebba0,*common,0x45a174,0x6401498,*common,
               0x64df490,0x6401228,0x64df830,0x15d9ca0,0x64df4a0,0x63f0a50,0x64df4c0]
    direct = {0x15d6730:'6submit',0x15d9ca0:'drop_in_place',0x63f0a50:'_Unwind_Resume'}
    fields, records = [], []
    for (off,k,a,s),va in zip(refs,targets,strict=True):
        assert a == -4 and src[off:off+4] == bytes(4)
        if va in got:
            frag,addr = got[va]
            assert k == 9 and frag in s[0] and rel[va] == addr
        elif va == 0x64df508:
            assert k == 9 and s[0] == 'memcpy'
        elif va in direct:
            assert k == 4 and direct[va] in s[0]
        else:
            assert k == 2
            if va == 0x15ebba0:
                assert 'Display' in s[0]
        fields.append((off,va+a))
        records.append([off,k,a,s[0],va,rel.get(va)])
    row = dict(start=pc,end=pc+535,symbol=name,target_body_sha256=place.sha(im.read(pc,535)))
    result, linked = place.compare(data,fdes,src,row,[fields])
    assert result['hits'] == [(hex(pc),0)]
    result.update(compiler=src.hex(),relocations=records,target_sha256=place.SHA)
    return result, linked


if __name__ == '__main__':
    print('RE-012 #3911', place.SHA, sys.version.split()[0])
    data,fdes,rel = place.image()
    im = key.image()
    lines = subprocess.check_output(['readelf','-rW',place.NODE],text=True).splitlines()
    line, = [s for s in lines if s.startswith('00000000064df508 ')]
    assert 'R_X86_64_GLOB_DAT' in line and 'memcpy@GLIBC_2.14' in line
    print(line)
    a,b = [compare(build(d),data,fdes,rel,im) for d in sys.argv[1:]]
    assert a == b
    (HERE/'results.json').write_text(json.dumps(a[0],indent=1)+'\n', encoding="utf-8")
    (HERE/'placed.hex').write_text(a[1].hex()+'\n', encoding="utf-8")
