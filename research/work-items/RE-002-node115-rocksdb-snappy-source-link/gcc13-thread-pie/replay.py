"""Compare PIE vtable destinations and resolved imports without loading either ELF."""
from pathlib import Path
from hashlib import sha256
import runpy
import struct
import tempfile

src = Path(__file__).resolve().parent.parent/'gcc13-thread-dispatch'
b = runpy.run_path(str(src/'replay.py'))
run, node, target, layout = (b[k] for k in ('run','node','target','layout'))
lld = Path(run('rustc','--print','sysroot'))/'lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld'
providers = {'gold':['ld.gold'], 'lld':[lld,'-flavor','gnu']}
libs = [Path(run('g++','-print-file-name='+x)) for x in
        ('libstdc++.so','libgcc_s.so.1','libc.so.6')]
options = ['-pie','-z','now','-e','_Z10backgroundPFvPvEPN7rocksdb16BGThreadMetadataE']
imports = ['_ZNSt6thread6_StateD2Ev@GLIBCXX_3.4.22','_ZdlPvm@CXXABI_1.3.9']
ibt = bytes.fromhex('f30f1efa')


def compile_object(obj):
    for args in [['g++'],['nm'],['readelf'],['rustc'],*providers.values()]:
        print(run(*args,'--version').splitlines()[0])
    for file in [src/'probe.cc',*libs]:
        print(file.name,sha256(file.read_bytes()).hexdigest())
    run('g++',*b['flags'],'-c',src/'probe.cc','-o',obj)
    print(b['flags'],sha256(obj.read_bytes()).hexdigest(),options)


def relative(buf,p,pc):
    return pc+p+4+struct.unpack_from('<i',buf,p)[0]


def edges(file):
    assert 'NOW PIE' in run('readelf','-Wd',file)
    rows = [line.split() for line in run('readelf','-Wr',file).splitlines()]
    return ({int(x[0],16):int(x[3],16) for x in rows if 'R_X86_64_RELATIVE' in x},
            {int(x[0],16):x[4] for x in rows if 'R_X86_64_JUMP_SLOT' in x})


def compare(file,fold,reference):
    rel,got = edges(file)
    syms = {x[3]:(int(x[0],16),int(x[1],16)) for line in run('nm','-S',file).splitlines()
            if len(x:=line.split())==4}
    binary = file.read_bytes()
    sections = [line.split(']')[1].split() for line in run('readelf','-WS',file).splitlines()
                if any(' '+name+' ' in line for name in ('.text','.plt','.plt.sec'))]

    def read(pc,n):
        offset, = [int(x[3],16)+pc-int(x[2],16) for x in sections
                   if int(x[2],16)<=pc<=int(x[2],16)+int(x[4],16)-n]
        return binary[offset:offset+n]

    seen = {}
    for caller,_,_,vt,*methods in layout:
        table, = [x[2] for x in b['records'][caller]['builds'][0]['fields']
                  if x[3]==vt and x[2].startswith('_ZTVNSt6thread')]
        tv,size = syms[table]
        assert size==40
        for i,(pc,suffix) in enumerate(zip(methods,['D1Ev','D0Ev','6_M_runEv'])):
            addr,n = syms['_Z'+table[4:-1]+suffix]
            pos = 16+i*8
            assert rel[tv+pos]==addr and reference[0][vt+pos]==pc
            assert int(b['frames'][pc][1],16)==pc+n
            raw = node[pc-4096:pc-4096+n]
            link = read(addr,n)
            corrected = bytearray(link)
            print('slot',hex(vt+pos),hex(tv+pos),hex(pc),hex(addr),raw.hex(),link.hex())
            fields = [7,19] if i==0 else [7,23,37] if i==1 else []
            for j,p in enumerate(fields):
                a,t = relative(link,p,addr),relative(raw,p,pc)
                if j==0:
                    assert (a,t)==(tv,vt)
                else:
                    for stub,slots,prefix,dest in [(read(a,16),got,ibt,a),
                            (node[t-4096:t-4096+16],reference[1],b'',t)]:
                        assert stub.startswith(prefix+b'\xff\x25')
                        cell = relative(stub,len(prefix)+2,dest)
                        assert slots[cell]==imports[j-1]
                        print('edge',hex(dest),stub.hex(),hex(cell),slots[cell])
                struct.pack_into('<i',corrected,p,t-p-4-pc)
                bad = bytearray(link)
                bad[p] ^= 1
                assert relative(bad,p,addr)!=a
            assert corrected==raw and (link==raw)==(i==2)
            seen[addr]=n
    assert (len(seen),sum(seen.values()))==((15,473) if fold else (18,575))
    print('distinct',len(seen),sum(seen.values()))


if __name__=='__main__':
    reference = edges(target)
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        obj,file = Path(tmp)/'states.o',Path(tmp)/'pie'
        compile_object(obj)
        for name,cmd in providers.items():
            for mode in ('none','safe','all'):
                run(*cmd,*options,'--icf='+mode,obj,*libs,'-o',file)
                print(name,mode,sha256(file.read_bytes()).hexdigest())
                compare(file,mode=='all' or (name=='gold' and mode=='safe'),reference)
