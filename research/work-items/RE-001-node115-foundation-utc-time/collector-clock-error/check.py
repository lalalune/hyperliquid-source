"""Test the error vtable identity and both calls to borrowed Duration Debug."""
from pathlib import Path
import runpy
import subprocess
import tempfile

if not (__debug__):
    raise AssertionError()
here = Path(__file__).resolve().parent
p = here.parent/'collector-clock'
lib = runpy.run_path(str(p/'check.py'))
run, image, compare, select, digest = (lib[k] for k in ('run','image','compare','select','digest'))
sections = lib['base']['sections']
payload = lib['base']['payload']


def data_relocs(path, symbol):
    table = run('objdump','-r',path)
    block = table.split('RELOCATION RECORDS FOR [.data.rel.ro.'+symbol+']:\n')[1].split('\n\n')[0]
    rows = []
    for line in block.splitlines()[1:]:
        print(line)
        off,kind,name = line.split()
        if not (kind=='R_X86_64_64'):
            raise AssertionError()
        rows.append((int(off,16),name))
    return rows


def build():
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        t=Path(tmp).resolve()
        subprocess.run(['bash',p/'build.sh',t,'16'],check=True)
        found={}
        paths={}
        for f in t.glob('probe.chrono-*.o'):
            obj=f.read_bytes()
            for names,body,_ in lib['functions'](obj):
                for name in names:
                    if any(x in name for x in ('Utc3now17h','15SystemTimeErrorNt','fmt..Debug')):
                        found[name]=(body,lib['operands'](obj,name),obj)
                        paths[name]=f
        clock=select(found,'Utc3now17h')
        fmt=select(found,'15SystemTimeErrorNt')
        vtable=clock[2][4]
        print('16 CGU UTC caller (unmatched)',len(clock[1]),digest(clock[1]))
        if not (len(clock[1])==264 and vtable[0:3]==(224,2,-4)):
            raise AssertionError()
        if not (vtable[4]==image[0x6403540:0x6403560]):
            raise AssertionError()
        if not (data_relocs(paths[clock[0]],vtable[3])==[(24,fmt[0])]):
            raise AssertionError()
        if not (fmt[2][2][3]==fmt[2][5][3]):
            raise AssertionError()
        name=fmt[2][2][3]
        callback=(name,*found[name])
        core,=t.glob('probe.core-*.o')
        obj=core.read_bytes()
        table={s['name']:s for s in sections(obj)}
        for i,va in [(0,0x46c5e9),(1,0x46e7c4),(3,0x46e7c5),(4,0x64078f8),
                     (6,0x46e7c2),(7,0x46e84d)]:
            _,_,_,sym,data=fmt[2][i]
            if i==4:
                data=payload(obj,table['.data.rel.ro.'+sym])
                rel=data_relocs(core,sym)
                if not ([x for x,_ in rel]==[24,32,40]):
                    raise AssertionError()
                for (_,s),method in zip(rel,['write_str','write_char','write_fmt']):
                    if not ('PadAdapter' in s and method in s):
                        raise AssertionError()
                if not (len(data)==48 and data==image[va-8192:va-8192+48]):
                    raise AssertionError()
            else:
                if i:
                    data=payload(obj,table['.rodata.'+sym])
                if not (data and data==image[va:va+len(data)]):
                    raise AssertionError()
            print(hex(va),data.hex())
            if i==0:
                if not (data==b'SystemTimeError'):
                    raise AssertionError()
                if not (b'InvalidUriParts'!=image[va:va+len(data)]):
                    raise AssertionError()
        return fmt[:3]+(None,),callback[:3]+(None,)


lib['verify']({0x1629420:0x1629545,0x1629a20:0x1629a29,0x16892a0:0x1689364,
               0x1629690:0x1629795},
              {0x6405558:0x1629420,0x64e1598:0x16892a0,0x6407910:0x1686bd0,
               0x6407918:0x1686b70,0x6407920:0x168aa10})
print(run('objdump','--version').splitlines()[0])
for lo,hi in [(0x1629765,0x1629788),(0x1629420,0x1629545),(0x1629a20,0x1629a29)]:
    for line in run('objdump','-d','-Mintel','--start-address='+hex(lo),
                    '--stop-address='+hex(hi),lib['node']).splitlines():
        if line.startswith(' '):
            print(line.split(' <')[0].rstrip())
fmt,cb=build()
if not ((fmt,cb)==build()):
    raise AssertionError()
r=compare(fmt,0x1629420,0x1629545,[
    (35,2,'',0x46c5e9),(82,2,'anon',0x46e7c4),(110,4,cb[0],0x1629a20),
    (137,2,'anon',0x46e7c5),(203,2,'anon',0x64078f8),(223,4,cb[0],0x1629a20),
    (248,2,'anon',0x46e7c2),(271,2,'anon',0x46e84d)],'rust-std')
s=compare(cb,0x1629a20,0x1629a29,[(5,9,'8DurationNt',0x64e1598)],'rust-core')
if not ('Debug3fmt' in cb[2][0][3]):
    raise AssertionError()
lib['save'](here,[(r,fmt[1]),(s,cb[1])])
negative=select(lib['build'](2),'15SystemTimeErrorNt')[1]
print('2 CGU formatter unmatched',len(negative),digest(negative),negative.hex())
if not (len(negative)==279):
    raise AssertionError()
with tempfile.TemporaryDirectory(dir='work') as tmp:
    test=Path(tmp)/'format'
    run('rustc','--edition=2024','-O','--test',here/'format.rs','-o',test)
    print(run(test).split('finished in')[0].strip())
