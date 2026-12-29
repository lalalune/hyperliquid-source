"""Offline Rust / GCC mixed PIE. No image is loaded."""
from hashlib import sha256
from pathlib import Path
from struct import unpack_from, iter_unpack, pack_into
from subprocess import check_output
from tempfile import TemporaryDirectory
from collections import Counter
import sys

here = Path(__file__).resolve().parent
node = Path('artifacts/node/115/hl-node')
digest = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
entry = '_Z10backgroundPFvPvEPN7rocksdb16BGThreadMetadataE'


def run(*args, cwd=None):
    return check_output(args, cwd=cwd, text=True).strip()


def pin(file):
    print(file.name, sha256(file.read_bytes()).hexdigest())


def builds(flags):
    with TemporaryDirectory(dir='work') as tmp:
        tmp = Path(tmp).resolve()
        src = here.parent/'gcc13-thread-dispatch/probe.cc'
        for tool in ['g++','readelf','nm','rustc']:
            print(run(tool,'--version').splitlines()[0])
        print(sys.version.split()[0])
        pin(src)
        for obj in ['Scrt1.o','crtbeginS.o','crtendS.o','crti.o','crtn.o']:
            file = Path(run('gcc','-print-file-name='+obj))
            pin(file)
            assert 'IBT, SHSTK' in run('readelf','-n',file)
        (tmp/'main.rs').write_text('fn main() {}\n', encoding="utf-8")
        run('g++','-std=c++17','-O3','-fPIC','-ffunction-sections','-c',src,'-o','states.o',cwd=tmp)
        pin(tmp/'states.o')
        assert 'IBT, SHSTK' in run('readelf','-n',tmp/'states.o')
        for flag in flags:
            print('link',flag or 'default')
            args = 'link-args=states.o -lstdc++ -Wl,-u,'+entry+',-Map=map'
            run('rustc','-O','main.rs','-C',args+(','+flag if flag else ''),cwd=tmp)
            elf = tmp/'main'
            pin(elf)
            assert 'Linker: LLD 22.1.2' in run('readelf','-p','.comment',elf)
            rows = (tmp/'map').read_text(encoding="utf-8").splitlines()
            inputs = [line.split()[-1].split('/')[-1] for line in rows
                      if ':(.init_array' in line or ':(.fini_array' in line]
            print(inputs)
            assert len(inputs)==3 and inputs[0]=='crtbeginS.o:(.fini_array)'
            assert inputs[1].startswith('libstd-') and inputs[1].endswith(':(.init_array.00099)')
            assert inputs[2]=='crtbeginS.o:(.init_array)'
            lib = next(line.split()[-1].split('(')[0] for line in rows if ':(.init_array.00099)' in line)
            pin(Path(lib))
            yield elf


class Image:
    def __init__(self,file):
        self.data = file.read_bytes()
        if file==node:
            assert sha256(self.data).hexdigest()==digest
            print('node115',digest)
        assert 'NOW PIE' in run('readelf','-Wd',file)
        self.sections = {}
        for line in run('readelf','-WS',file).splitlines():
            x = line.partition(']')[2].split()
            if x and x[0].startswith('.'):
                self.sections[x[0]] = tuple(int(i,16) for i in x[2:5])
        plt = self.section('.plt')
        slots = [x.split() for x in run('readelf','-Wr',file).splitlines() if 'JUMP_SLOT' in x]
        assert len(slots)==(278 if file==node else 7)
        self.names = set()
        for i,row in enumerate(slots,1):
            pc = self.sections['.plt'][0]+16*i
            assert plt[i*16:i*16+2]==b'\xff\x25'
            assert pc+6+unpack_from('<i',plt,i*16+2)[0]==int(row[0],16)
            self.names.add(row[4])
        if file!=node:
            print('plain PLT',sorted(self.names))
        self.rel = {}
        for va,info,value in iter_unpack('<QQq',self.section('.rela.dyn')):
            if info==8:
                assert va not in self.rel
                self.rel[va] = value
        if file!=node:
            self.sym = {x[-1]:int(x[0],16) for row in run('nm',file).splitlines()
                        if len(x:=row.split())==3}

    def section(self,key):
        _,p,n = self.sections[key]
        return self.data[p:p+n]

    def read(self,key,va,n):
        start,p,size = self.sections[key]
        assert start<=va<=start+size-n
        return self.data[p+va-start:p+va-start+n]

    def symbol(self,suffix):
        v, = [v for k,v in self.sym.items() if k.endswith(suffix)]
        return v


def check(img,target,apply):
    groups = Counter()
    for va,value in img.rel.items():
        key, = [k for k,(a,_,n) in img.sections.items() if a and a<=va<=a+n-8
                and k not in ('.tbss','.bss')]
        word, = unpack_from('<Q',img.read(key,va,8))
        assert word==(value if apply else 0), (key,va,word,value)
        groups[key, bool(value)] += 1
    print('RELATIVE',len(img.rel),sorted(groups.items()))
    first = img.sections['.fini_array'][0]
    assert img.sections['.init_array'][0]==first+8
    slots = [img.rel[first+i] for i in (0,8,16)]
    if target:
        assert first==0x63f36c0 and slots==[0x14193a0,0x5ca55c0,0x14193e0]
        cells = [0x6500000,0x6500008]
        reg = 0x1419360
    else:
        assert slots==[img.sym['__do_global_dtors_aux'],img.symbol('12init_wrapper'),img.sym['frame_dummy']]
        cells = [img.symbol('4ARGC.0'),img.symbol('4ARGV.0')]
        reg = img.sym['register_tm_clones']
    print(hex(first),list(map(hex,slots)),img.section('.fini_array').hex(),img.section('.init_array')[:16].hex())
    pc = slots[1]
    raw = img.read('.text',pc,18)
    frame = img.read('.text',slots[2],9)
    assert frame[4]==233 and slots[2]+9+unpack_from('<i',frame,5)[0]==reg
    print('argv',raw.hex(),list(map(hex,cells)),'frame',frame.hex(),hex(reg))
    a,_,size = img.sections['.bss']
    out = bytearray(raw)
    for j,(p,cell) in enumerate(zip((6,13),cells)):
        assert a<=cell<=a+size-8 and pc+p+4+unpack_from('<i',raw,p)[0]==cell
        pack_into('<i',out,p,0x6500000+8*j-0x5ca55c0-p-4)
    return raw,bytes(out),frame


if __name__=='__main__':
    ref = Image(node)
    frames = Path('work/index/node-115-fde.tsv').read_text(encoding="utf-8").splitlines()
    print(next(line for line in frames if line.startswith('0x5ca55c0\t0x5ca55d2\t')))
    original,placed,frame = check(ref,True,False)
    assert original==placed
    for i,elf in enumerate(builds(['','--apply-dynamic-relocs'])):
        img = Image(elf)
        assert img.names<=ref.names
        raw,out,body = check(img,False,i==1)
        assert raw!=original and out==original and body==frame
        print('argv raw',sum(a==b for a,b in zip(raw,original)),'placed 18 frame raw 9')
        if i==0:
            previous = img
        else:
            assert previous.rel==img.rel and previous.section('.text')==img.section('.text')
    for key in ('.init_array','.fini_array','.got','.data','.data.rel.ro'):
        start,p,size = ref.sections[key]
        va = next(v for v in ref.rel if start<=v<start+size)
        copy = bytearray(ref.data)
        copy[p+va-start]^=1
        original_data,ref.data = ref.data,copy
        try:
            check(ref,True,False)
        except AssertionError as exc:
            assert exc.args[0]==(key,va,1,ref.rel[va])
            print('rejected changed word',key,hex(va))
        else:
            raise AssertionError('accepted mutation')
        ref.data = original_data
