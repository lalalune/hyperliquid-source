"""Static comparison of six distinct libstdc++ specializations."""
from pathlib import Path
from hashlib import sha256
import runpy
import struct
import tempfile

here = Path(__file__).resolve().parent
b = runpy.run_path(str(here.parent/'gcc13-options-cleanup/replay.py'))
node, target, frames, records = (b[k] for k in ('node','target','frames','records'))
run, check, extract, rel, word = (b[k] for k in ('run','check','extract','relocations','word'))
# caller, name, typeinfo, vtable, complete and deleting destructor, invoker
layout = [
    (0x5e037c0,0x96e8e0,0x64ca6f0,0x64caba8,0x5df78e0,0x5df7900,0x5df76f0),
    (0x5eac7a0,0x9702c0,0x64cc120,0x64cc138,0x5eab260,0x5eab280,0x5eab230),
    (0x5f22020,0x970c60,0x64cc7b8,0x64cc7d0,0x5f1f9a0,0x5f1f9c0,0x5f1f970),
    (0x602f030,0x974a20,0x64d1c98,0x64d1cb0,0x602eb10,0x602eb30,0x602eae0),
    (0x604a150,0x974da0,0x64d1df0,0x64d1e98,0x60499c0,0x60499e0,0x6049800),
    (0x61d5020,0x97ec00,0x64d7be8,0x64d7c80,0x61d3ce0,0x61d3d00,0x61d3cc0)]
flags = ['-std=c++17','-O3','-fPIC','-ffunction-sections']


def compare(tmp):
    for tool in ('g++','readelf','objcopy'):
        print(run(tool,'--version').splitlines()[0])
    print(flags, sha256((here/'probe.cc').read_bytes()).hexdigest())
    obj, neg = tmp/'on.o', tmp/'off.o'
    for file, extra in [(obj,[]),(neg,['-fno-rtti'])]:
        run('g++',*flags,*extra,'-c',here/'probe.cc','-o',file)
        print(extra, sha256(file.read_bytes()).hexdigest())
    plt = {'_ZdlPvm':0x63f0d80, '_ZNSt6thread6_StateD2Ev':0x63f12a0}
    dynamic = run('readelf','-Wr',target).splitlines()
    for symbol, va in plt.items():
        line, = [l for l in dynamic if 'JUMP_SLOT' in l and symbol+'@' in l]
        print(line)
        check('PLT',va,b'\xff\x25'+struct.pack('<i',int(line.split()[0],16)-va-6),4096,[2])
    imports = {'_ZTVN10__cxxabiv120__si_class_type_infoE':(261,'CXXABI_1.3'),
               '_ZTINSt6thread6_StateE':(340,'GLIBCXX_3.4.22')}
    dyn = run('readelf','-W','--dyn-syms',target).splitlines()
    for sym,(idx,ver) in imports.items():
        line, = [l for l in dyn if sym+'@'+ver in l.split()]
        print(line)
        assert line.split()[0] == str(idx)+':'
    offsets = {}
    for pos in range(0x6be8,0x16a8b0,24):
        offsets.setdefault(struct.unpack_from('<Q',node,pos)[0],[]).append(pos)
    eh = extract(obj,'.eh_frame')
    pcs = {s:p for p,k,s,a in rel(obj,'.eh_frame') if k=='R_X86_64_PC32' and a==0}
    aliases = [l.split() for l in run('readelf','-Ws',obj).splitlines() if ' FUNC ' in l]
    text = unwind = names = 0
    for caller,name,ti,vt,d1,d0,invoke in layout:
        row = records[caller]
        build = row['builds'][0]
        body = node[caller-4096:row['end']-4096]
        assert sha256(body).hexdigest()==row['sha256']
        (p,k,vtable,addr,add), = [x for x in build['fields'] if x[2].startswith('_ZTVNSt6thread11_State_impl') and x[3]==vt]
        assert (k,add)==(42,-4) and caller+p+4+struct.unpack_from('<i',body,p)[0]==vt
        print(build['symbol'],hex(caller+p-3),body[p-3:p+24].hex(),vtable)
        state = vtable[4:]
        info,ts = '_ZTI'+state,'_ZTS'+state
        prefix = '_Z'+state[:-1]
        complete,deleting,runfn,base = [prefix+s for s in ('D1Ev','D0Ev','6_M_runEv','D2Ev')]
        alias = [x for x in aliases if x[-1] in (complete,base)]
        assert len(alias)==2 and alias[0][1:7]==alias[1][1:7]
        dest = {complete:d1,deleting:d0,runfn:invoke,info:ti,ts:name}
        raw = extract(obj,'.rodata.'+ts)
        assert raw==state.encode()+b'\0' and not extract(neg,'.rodata.'+ts)
        check('name',name,raw,0,[0,-1])
        names += len(raw)
        for sym,va,size in [(vtable,vt,40),(info,ti,24)]:
            sec = '.data.rel.ro.'+sym
            raw = extract(obj,sec)
            assert len(raw)==size
            check(sym,va,raw,8192,[0,8])
            entries = rel(obj,sec)
            print(hex(va),entries)
            if sym==vtable:
                assert entries[0]==(8,'R_X86_64_64',info,0)
                assert rel(neg,sec)==entries[1:]
            else:
                assert not extract(neg,sec)
            assert [p for p,_,_,_ in entries]==list(range(8 if size==40 else 0,size,8))
            for i in range(size):
                assert len(offsets.get(va+i,[]))==int(i in [x[0] for x in entries])
            for p,k,ref,a in entries:
                assert k=='R_X86_64_64'
                tag = 8
                if ref in imports:
                    tag = imports[ref][0]<<32 | 1
                else:
                    a += dest[ref]
                check('RELA',offsets[va+p][0],struct.pack('<QQq',va+p,tag,a),0,[0,8,16])
        for sym,va in [(base,d1),(deleting,d0),(runfn,invoke)]:
            sec = '.text.'+sym
            code = extract(obj,sec)
            assert code==extract(neg,sec)
            patches = [] if sym==runfn else rel(obj,sec)
            if sym==runfn:
                for file in (obj,neg):
                    assert '.rela'+sec not in run('readelf','-SW',file)
            else:
                assert patches==rel(neg,sec)
            print(sym,code.hex(),patches)
            for p,k,ref,a in patches:
                if ref==vtable:
                    assert k=='R_X86_64_REX_GOTPCRELX' and code[p-2]==139
                    code[p-2]=141
                    to=vt
                else:
                    assert k=='R_X86_64_PLT32'
                    to=plt[ref]
                word(code,p,to+a-va-p)
            check('text',va,code,4096,[0,-1]+[x[0] for x in patches])
            text += len(code)
            row = frames[va]
            assert len(row)==7 and int(row[1],16)==va+len(code)==va+int(row[2])
            f,cie = (int(x,16) for x in row[4:6])
            start = pcs[sec]-8
            length = struct.unpack_from('<I',eh,start)[0]+4
            frame = eh[start:start+length]
            word(frame,4,f+4-cie)
            word(frame,8,va-f-8)
            check('FDE',f,frame,0,[4,8,12,-1])
            unwind += length
    print('states=6 methods=18 RELA=1008 text=%d FDE=%d names=%d'%(text,unwind,names))


if __name__=='__main__':
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        compare(Path(tmp))
