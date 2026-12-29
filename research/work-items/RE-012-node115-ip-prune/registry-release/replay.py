"""Offline IP registry cleanup placement, from repository root."""
import json, runpy, subprocess, sys
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

here = Path(__file__).resolve().parent
items = here.parents[1]
base = runpy.run_path(str(items/'RE-012-node115-registry-keys/getter-placement/replay.py'))
key, place = base['key'], base['place']
sha = place.sha
data, fdes, rel = place.image()
registry = json.loads(Path('research/byte-windows.json').read_text(encoding="utf-8"))['windows']
md = Cs(CS_ARCH_X86, CS_MODE_64)
print(place.SHA,sys.version.split()[0],subprocess.check_output(['rustc','+1.95.0','-V'],text=True).strip())

def body(pc):
    return data[pc-4096:pc-4096+fdes[pc][0]]

def target(pc):
    code = body(pc)
    ins = list(md.disasm(code,pc))
    assert sum(i.size for i in ins)==len(code)
    return {i.address:i for i in ins}

def edge(ins,site,dest):
    i = ins[site]
    assert i.mnemonic=='call' and int(i.op_str,16)==dest
    print(hex(site),i.bytes.hex(),i.mnemonic,i.op_str)

def known(pc):
    row, = (x for x in registry if x['start']==pc)
    assert sha(body(pc))==row['target_body_sha256']
    print(hex(pc),row['id'])

def build(directory, source, level, test=False):
    deps = Path(directory)/'release/deps'
    out = deps.parent/(source.stem+str(level)+('.test' if test else '.o'))
    cmd = ['rustc','+1.95.0','--edition=2024','-O','-Adead_code','-Crelocation-model=pie',
           f'-Cllvm-args=-inline-threshold={level}',f'-Cllvm-args=-inlinehint-threshold={level}',
           '-L',f'dependency={deps}']
    for crate in ('node115_base','tikv_jemallocator','parking_lot','tokio'):
        lib, = deps.glob('lib'+crate+'-*.rlib')
        cmd.extend(['--extern',f'{crate}={lib}'])
        if test:
            print(lib.name,sha(lib.read_bytes()))
    cmd += ['--test','-Clto=thin'] if test else ['--crate-type=lib','--emit=obj']
    subprocess.run(cmd+[source,'-o',out],check=True)
    if test:
        print(subprocess.check_output([out,'--test-threads=1'],text=True))
    else:
        print(level,sha(out.read_bytes()))
        return key.Object(out)

def compare(obj, specs, layout, source):
    blob = bytearray()
    rows = []
    for label, fragment, pc in specs:
        _,sym,sec,raw = key.select([obj],fragment,0)
        fields,bindings = [],[]
        for off,k,a,(name,*_) in obj.rela(sec):
            assert raw[off:off+4]==bytes(4) and a==-4 and k in (4,9)
            dest, = (v for f,v in layout.items() if f in name)
            assert (k==9)==(dest>=0x64df000)
            assert k==9 or dest in fdes or dest==0x63f0a50
            fields.append((off,dest+a))
            bindings.append(dict(offset=off,kind=k,addend=a,symbol=name,destination=dest,
                                 resolved=rel.get(dest) if k==9 else None))
        hits = [q for q,(n,_) in fdes.items() if n==len(raw) and place.link(raw,q,fields)==body(q)]
        print(label,len(raw),list(map(hex,hits)))
        assert pc in hits
        placed = place.link(raw,pc,fields)
        expected = body(pc)
        assert placed==expected
        for i,(off,value) in enumerate(fields):
            bad = fields.copy()
            bad[i] = (off,value+1)
            assert place.link(raw,pc,bad)!=expected
        for i in range(len(raw)):
            bad = bytearray(placed)
            bad[i] ^= 1
            assert bad!=expected
        count = sum(x==y for x,y in zip(raw,expected))
        print(hex(pc),len(blob),count,len(raw),len(fields),'field shifts rejected, all byte mutations rejected')
        rows.append(dict(label=label,start=pc,size=len(raw),offset=len(blob),fde=fdes[pc][1],
            dependency='rust-core',symbol=sym,source_sha256=sha(source),
            source_body_sha256=sha(raw),raw=raw.hex(),target=expected.hex(),raw_equal=count,
            placed_equal=len(raw),target_body_sha256=sha(expected),bindings=bindings,hits=hits))
        blob.extend(placed)
    return dict(target_sha256=place.SHA,records=rows),blob

def run(directory):
    src = here/'ring.rs'
    build(directory,src,250,True)
    control = build(directory,src,150)
    old = key.select([control],'mutex..Mutex',0)[3]
    assert len(old)==9
    obj = build(directory,src,250)
    layout = {'..Ring$u20$as':0x476bc90,'..BTreeMap$LT$':0x4766fc0,
              '_rjem_sdallocx':0x64df4a0,'_Unwind_Resume':0x63f0a50}
    result,blob = compare(obj,[('registry','LT$ring..Registry',0x4770730),
                               ('locked registry','mutex..Mutex',0x47702e0)],layout,src.read_bytes())
    result['control'] = old.hex()
    helper = key.select([obj],'LT$ring..Ring$u20$as$u20$core..ops..drop..Drop$GT$4drop',0)[3]
    result['ring_control'] = helper.hex()
    print('ring helper',len(helper),'target',len(body(0x476bc90)))
    return result,blob

if __name__=='__main__':
    ctor = target(0x47710e0)
    assert len(body(0x47710e0))==1402
    for pc in (0x4766fc0,0x476bc90):
        known(pc)
    for site,pc in [(0x47715b0,0x4770730),(0x4771614,0x47702e0)]:
        edge(ctor,site,pc)
        print(ctor[site-(5 if pc==0x4770730 else 8)].op_str)
    a,b = sys.argv[1:]
    result,blob = run(a)
    assert (result,blob)==run(b)
    (here/'placed.hex').write_text(blob.hex()+'\n', encoding="utf-8")
    (here/'results.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
