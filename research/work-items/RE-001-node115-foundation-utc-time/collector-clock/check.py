"""Static ThinLTO placement for the foundation UTC path. Never run probe."""
from pathlib import Path
import json
import runpy
import struct
import subprocess
import tempfile

if not (__debug__):
    raise AssertionError()
here = Path(__file__).resolve().parent
base = runpy.run_path(str(here.parent/'compare.py'))
digest, functions, operands = (base[k] for k in ('digest','object_functions','object_operands'))
node = Path('artifacts/node/115/hl-node')
image = node.read_bytes()
sha = digest(image)
if not (sha == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'):
    raise AssertionError()


def run(*args):
    return subprocess.check_output(args,text=True)


def build(units):
    with tempfile.TemporaryDirectory(dir='work') as t:
        subprocess.run(['bash',here/'build.sh',str(Path(t).resolve()),str(units)],check=True)
        found = {}
        for pattern in ('probe.chrono-*.o','probe.node115_base-*.o'):
            for f in Path(t).glob(pattern):
                obj = f.read_bytes()
                for names, body, _ in functions(obj):
                    for name in names:
                        if any(s in name for s in ('7utc_now17h','3Utc3now17h','15SystemTimeErrorNt')):
                            if not (name not in found):
                                raise AssertionError()
                            found[name] = (body,operands(obj,name),obj)
        return found


def select(found, token):
    name, = [n for n in found if token in n]
    return name,*found[name]


def verify(fdes, slots):
    print('RE-001 #3906 node #115 Linux x86-64',sha)
    for tool in ('rustc','cargo','readelf','python3'):
        print(run(tool,'--version').splitlines()[0])
    for f in ('src/node115-base/src/time.rs','src/node115-base/Cargo.lock',
              'src/node115-base/vendor/chrono-0.4.38/src/offset/utc.rs'):
        print(f,digest(Path(f).read_bytes()))
    for row in run('readelf','-SW',node).splitlines():
        for name,delta in (('.text',4096),('.rodata',0),('.data.rel.ro',8192)):
            if ' '+name+' ' in row:
                print(row)
                if not (int(row.split()[3],16)-int(row.split()[4],16)==delta):
                    raise AssertionError()
    for row in run('readelf','-rW',node).splitlines():
        if 'R_X86_64_RELATIVE ' in row and int(row.split()[0],16) in slots:
            print(row)
            if not (slots.pop(int(row.split()[0],16))==int(row.split()[-1],16)):
                raise AssertionError()
    if not (not slots):
        raise AssertionError()
    with subprocess.Popen(['readelf','-wf',node],text=True,stdout=subprocess.PIPE) as proc:
        for line in proc.stdout:
            if ' FDE ' in line:
                lo,hi = [int(v,16) for v in line.split('pc=')[1].split('..')]
                if lo in fdes:
                    print(line.strip())
                    if not (fdes.pop(lo)==hi):
                        raise AssertionError()
    if not (not fdes and proc.returncode==0):
        raise AssertionError()


def compare(item,pc,end,fields,dependency):
    name,body,refs,obj=item
    target=image[pc-4096:end-4096]
    print(name,hex(pc),len(body),digest(body))
    print('target',target.hex())
    if not (len(target)==len(body) and len(refs)==len(fields)):
        raise AssertionError()
    linked=bytearray(body)
    rows=[]
    for (off,kind,add,sym,data),(offset,typ,token,va) in zip(refs,fields):
        if not ((off,kind,add)==(offset,typ,-4) and token in sym):
            raise AssertionError()
        if not (body[off:off+4]==bytes(4)):
            raise AssertionError()
        struct.pack_into('<i',linked,off,va+add-pc-off)
        rows.append(dict(offset=off,kind=kind,addend=add,width=4,symbol=sym,va=hex(va)))
    print('differences',[(i,a,b) for i,(a,b) in enumerate(zip(linked,target)) if a!=b])
    if not (linked==target):
        raise AssertionError()
    for index in [0]+[r[0] for r in refs]:
        bad=linked.copy()
        bad[index]^=1
        if not (bad!=target):
            raise AssertionError()
    count=sum(a==b for a,b in zip(body,target))
    print('raw',count,'placed',len(body),'rejected mutations',1+len(refs))
    return dict(label=name,dependency=dependency,start=pc,end=end,size=len(body),
                source_sha256=digest(body),target_sha256=digest(target),raw_equal=count,
                placed_equal=len(body),relocations=rows)


def save(path,pairs):
    data=b''
    records=[]
    for record,body in pairs:
        record['offset']=len(data)
        data+=body
        records.append(record)
    (path/'compiler.hex').write_text(data.hex()+'\n')
    (path/'records.json').write_text(json.dumps(dict(target_sha256=sha,bodies=records),indent=2)+'\n')


if __name__=='__main__':
    verify({0x1567a40:0x1567a46,0x1629690:0x1629795,0x1629420:0x1629545,
            0x5c84210:0x5c842d6,0x5c842e0:0x5c843a9,0x1628f50:0x16290ca,
            0x1680c10:0x1680c29,0x1680c30:0x1680c82,0x4e3dfb0:0x4e3e226},
           {0x64f00f0:0x1567a40,0x64e0990:0x1629690,0x64dfff0:0x1628f50,
            0x64df6a0:0x1680c30,0x64df830:0x1680c10,0x6405558:0x1629420,
            0x6405560:0x44595a,0x6405578:0x44595a})
    call=image[0x4e3dfca-4096:0x4e3dfd0-4096]
    print('collector',call.hex())
    if not (call[:2]==b'\xff\x15' and 0x4e3dfd0+struct.unpack('<i',call[2:])[0]==0x64e0990):
        raise AssertionError()
    neg=select(build(16),'Utc3now')[1]
    print('16 CGUs unmatched',len(neg),digest(neg),neg.hex())
    if not (len(neg)==264):
        raise AssertionError()
    a,b=build(2),build(2)
    if not ({n:v[:2] for n,v in a.items()}=={n:v[:2] for n,v in b.items()}):
        raise AssertionError()
    wrapper=select(a,'7utc_now')
    clock=select(a,'Utc3now')
    first=compare(wrapper,0x1567a40,0x1567a46,[(2,9,clock[0],0x64e0990)],None)
    second=compare(clock,0x1629690,0x1629795,[
        (16,4,'Timespec3now',0x5c842e0),(60,4,'Timespec12sub_timespec',0x5c84210),
        (164,9,'from_num_days_from_ce_opt',0x64dfff0),(216,2,'anon',0x46c5fb),
        (223,2,'anon',0x6405540),(230,2,'anon',0x6405560),
        (244,9,'result13unwrap_failed',0x64df6a0),(251,2,'anon',0x6405578),
        (257,9,'option13unwrap_failed',0x64df830)],'chrono 0.4.38')
    refs=clock[2]
    if not (refs[3][4]==image[0x46c5fb:0x46c618]==b'system time before Unix epoch'):
        raise AssertionError()
    if not (refs[4][4]==image[0x6403540:0x6403560]==struct.pack('<4Q',0,16,8,0)):
        raise AssertionError()
    for i,va in [(5,0x6405560),(7,0x6405578)]:
        src=refs[i][4]
        dst=image[va-8192:va-8192+24]
        print('Location',src.hex(),dst.hex())
        if not (src[16:]==dst[16:] and src[8:16]!=dst[8:16]):
            raise AssertionError()
    if not (image[0x44595a:0x44595a+62].endswith(b'chrono/src/offset/utc.rs')):
        raise AssertionError()
    print('vtable',refs[4][4].hex())
    save(here,[(first,wrapper[1]),(second,clock[1])])
