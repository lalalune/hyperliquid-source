"""Place the shared observer and companion cancellation paths."""
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
base = runpy.run_path(str(HERE.parents[1]/'RE-012-node115-registry-keys/getter-placement/replay.py'))
key, place = base['key'], base['place']

def build(directory, stem):
    deps = Path(directory)/'release/deps'
    lib, = deps.glob('libtokio-*.rlib')
    out = deps.parent/(stem+'.o')
    subprocess.run(['rustc','+1.95.0','--edition=2021','-O','--emit=obj','--crate-type=lib',
                    '-L',f'dependency={deps}','--extern',f'tokio={lib}',HERE/(stem+'.rs'),
                    '-o',out],check=True)
    print(directory,stem,place.sha(lib.read_bytes()),place.sha(out.read_bytes()))
    return key.Object(out)


def body(obj, stem, name, size):
    _, symbol, sec, src = key.select([obj], 'drop_in_place$LT$'+stem+'..'+name+'..',0)
    tables = [s for s in obj.data if s.startswith('.data.rel.ro.') and
              any(at == 0 and sym[1] == sec for at,k,a,sym in obj.rela(s))]
    table, = tables
    assert obj.data[table] == struct.pack('<4Q',0,size,8,0)
    drop,poll = list(obj.rela(table))
    assert drop[:3] == (0,1,0) and poll[:3] == (24,1,0) and name in poll[3][1]
    return symbol, sec, src


def compare(directory):
    control = build(directory,'sleep')
    obj = build(directory,'tasks')
    rows, blob = [], bytearray()
    for name, size, table, pc, poll in [
        ('observer',168,0x64014a8,0x15d9ca0,0x15d6e00),
        ('companion',160,0x64012e8,0x15e04b0,0x15d5b00),
    ]:
        assert (rel[table],rel[table+24]) == (pc,poll)
        assert im.read(table,32) == struct.pack('<4Q',0,size,8,0)
        assert fdes[pc][0] == 135 and poll in fdes
        _,_,short = body(control,'sleep',name,size)
        symbol,sec,src = body(obj,'tasks',name,size)
        assert len(short) == 37
        for i in range(3):
            assert short[9*i:9*i+8] == src[4+9*i:12+9*i]
        fields,records = [],[]
        for (at,k,a,sym),fragment,va,kind in zip(obj.rela(sec),
                ['drop_slow','drop_slow','release_timer','release_timer','_Unwind_Resume','panic_in_cleanup'],
                [*place.HANDLE,0x15df190,0x15df190,0x63f0a50,0x64df4c0],
                [9,9,4,4,4,9],strict=True):
            assert fragment in sym[0] and k == kind and a == -4 and src[at:at+4] == bytes(4)
            fields.append((at,va+a))
            records.append([at,k,a,sym[0],va,rel.get(va)])
        assert records[0][3] != records[1][3]
        swapped = [(fields[i][0],fields[1-i][1]) for i in range(2)] + fields[2:]
        row = dict(start=pc,end=pc+135,symbol=symbol,target_body_sha256=place.sha(im.read(pc,135)))
        result, linked = place.compare(data,fdes,src,row,[fields,swapped])
        assert result['hits'] == [(hex(pc),0)]
        result.update(offset=len(blob),control=short.hex(),compiler=src.hex(),relocations=records,
                      table=table,size=size,poll=poll,trials=len(result['trials']))
        rows.append(result)
        blob.extend(linked)
    return rows,blob


print('RE-012 #3911',place.SHA,sys.version.split()[0])
data,fdes,rel = place.image()
im = key.image()
timer = HERE.parents[1]/'RE-002-node115-tokio-runtime-drops-link/linked-code.bin'
assert fdes[0x15df190][0] == 136
assert timer.read_bytes()[2354:2490] == im.read(0x15df190,136)
caller = bytes.fromhex((HERE.parent/'observer-box/placed.hex').read_text(encoding="utf-8"))
assert caller == im.read(0x15d2fb0,535)
assert caller[497:502] == struct.pack('<Bi',0xe8,0x15d9ca0-0x15d31a6)
a,b = [compare(d) for d in sys.argv[1:]]
assert a == b
(HERE/'placed.hex').write_text(a[1].hex()+'\n', encoding="utf-8")
(HERE/'results.json').write_text(json.dumps(dict(target=place.SHA,records=a[0]),indent=1)+'\n', encoding="utf-8")
