"""Place the recurring observer and check its delay unwind edge."""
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
pc = 0x15d6e00
assert rel[0x64014c0] == pc and rel[0x64014a8] == 0x15d9ca0
assert rel[0x64e1360] == 0x1681e80
assert im.read(rel[0x64014c8],14) == b'base/src/lu.rs'
assert im.read(0x64014d0,16) == struct.pack('<QII',14,220,26)
assert fdes[0x15d5cb0][0] == 955
print('RE-012 #3911',place.SHA,sys.version.split()[0])
box = bytes.fromhex((HERE.parent/'observer-box/placed.hex').read_text(encoding="utf-8"))
assert box == im.read(0x15d2fb0,535)
for va, seconds in [(0x15d3035,1.),(0x15d30f9,30.)]:
    assert im.read(va,23) == b'\x48\xb8'+struct.pack('<d',seconds)+bytes.fromhex(
        '4889442430 c68424d000000000')
    print(hex(va),seconds,'seconds, fresh tag')
timer = HERE.parents[1]/'RE-002-node115-tokio-delay-drops-link/linked-code.bin'
assert timer.read_bytes()[864:990] == im.read(0x15df2a0,126)
spec = [
    ('anon',2,0x64014c8), ('resumed_panic',9,0x64e1360),
    ('loops..delay..',4,0x15df2a0), ('panic_in_cleanup',9,0x64df4c0),
    ('loops5delay28',4,0x15d5cb0), ('drop_slow',9,place.HANDLE[0]),
    ('drop_slow',9,place.HANDLE[1]), ('release_timer',4,0x15df190),
    ('release_timer',4,0x15df190), ('panic_in_cleanup',9,0x64df4c0),
    ('_Unwind_Resume',4,0x63f0a50)]
def compare(directory):
    def poll(edition):
        return key.select([build(directory,'loops',edition)],'loops5erase28',0)
    control = poll('2021')[3]
    obj,symbol,sec,src = poll('2024')
    assert len(control) == 231 and len(src) == 225
    fields, records = [], []
    for (at,k,a,sym),(name,kind,va) in zip(obj.rela(sec),spec,strict=True):
        assert name in sym[0] and k == kind and a == -4 and src[at:at+4] == bytes(4)
        fields.append((at,va+a))
        records.append([at,k,a,sym[0],va,rel.get(va)])
    swapped = fields.copy()
    for i in (5,6):
        swapped[i] = (fields[i][0],fields[11-i][1])
    row = dict(start=pc,end=pc+len(src),symbol=symbol,
               target_body_sha256=place.sha(im.read(pc,len(src))))
    result,linked = place.compare(data,fdes,src,row,[fields,swapped])
    assert result['hits'] == [(hex(pc),0)]
    result.update(label='TCP recurring observer poll',dependency=None,offset=0,
                  size=len(src),compiler=src.hex(),control2021=control.hex(),
                  relocations=records,trials=len(result['trials']))
    return result,linked

a,b = [compare(d) for d in sys.argv[1:]]
assert a == b
(HERE/'placed.hex').write_text(a[1].hex()+'\n', encoding="utf-8")
(HERE/'results.json').write_text(json.dumps(dict(target=place.SHA,records=[a[0]]),indent=1)+'\n', encoding="utf-8")
