"""Trace duration promotion into core sort. Compare full object sections."""
from pathlib import Path
from hashlib import sha256
import struct
import subprocess
import sys
import tempfile

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent/'duration-owners'))
from replay import data, secs, rela, decode, validate, TARGET

assert __debug__
slots = {s:d for s,t,d in struct.iter_unpack('<QQq',data[rela['offset']:rela['offset']+rela['size']]) if t==8}
quick, scratch, four, median, short = 0x42be030,0x4384f40,0x4364dc0,0x435d080,0x4370010
drift = 0x3deffc0


def raw(a,n):
    sec, = [s for s in secs if s['name'] in ('.rodata','.data.rel.ro','.plt','.text')
            and s['address'] <= a and a+n <= s['address']+s['size']]
    p = sec['offset']+a-sec['address']
    return data[p:p+n]


def run(*args):
    return subprocess.check_output(args,text=True).splitlines()


for tool in ('rustc','objdump','readelf'):
    print(run(tool,'--version')[0])
print('promote.rs',sha256((here/'promote.rs').read_bytes()).hexdigest())
for line in run('readelf','-Wr',TARGET):
    if line.startswith(('00000000064df508','00000000064ee178')):
        print(line)
        if '64df508' in line:
            assert 'GLOB_DAT' in line and 'memcpy@GLIBC_2.14' in line
            memcpy = True
        else:
            assert 'JUMP_SLOT' in line and '_Unwind_Resume' in line
            unwind = True
assert memcpy and unwind and raw(0x63f0a50,6)==bytes.fromhex('ff2522d70f00')
for a,d in [(0x64e9240,0x36f0d60),(0x64e9818,quick),(0x64dfb58,0x1686060),
            (0x64df6b8,0x1680e80),(0x64df570,0x16817e0),
            (0x64840d0,0x440d59),(0x64840e8,0x440d59)]:
    assert slots[a]==d
    print('RELATIVE',hex(a),hex(d))

for a,sites in [(0x3cc83c0,[0x3cc8516,0x3cc851c,0x3cc8521,0x3cc855f]),
                (0x387e760,[0x387e78c,0x387e791,0x387e7ae,0x387e835,0x387e88d,0x387e891,
                            0x387e898,0x387e8a3,0x387e8ca,0x387e8d0]),
                (0x36f0d60,[0x36f0dfd]),
                (drift,[0x3df00f4,0x3df04fb,0x3df0555,0x3df07c4])]:
    body = decode(a)
    index = {i.address:i for i in body}
    for site in sites:
        i=index[site]
        print(hex(site),i.bytes.hex(),i.mnemonic,i.op_str)
    if a==0x3cc83c0:
        validate(body,0x387e760,[0x3cc855f-a])
        assert index[0x3cc851c].operands[-1].imm==63 and index[0x3cc8521].mnemonic=='jbe'
    elif a==0x387e760:
        validate(body,short,[0x387e8a3-a])
        assert index[0x387e88d].operands[-1].imm==21
        assert index[0x387e891].mnemonic=='jae' and index[0x387e891].operands[0].imm==0x387e8bf
        assert index[0x387e8ca].disp+0x387e8d0==0x64e9240
    elif a==drift:
        assert all(index[x].mnemonic=='call' and x+6+index[x].disp==0x64e9818 for x in sites)
    else:
        validate(body,drift,[0x36f0dfd-a])

names={'9quicksort17':quick,'with_scratch17':scratch,'median3_rec17':median,
       'sort4_stable17':four,'insertion_sort_shift_left17':short}
bindings={'with_scratch17':scratch,'median3_rec17':median,'sort4_stable17':four,
          '5drift4sort17':drift,'9quicksort17':0x64e9818,'memcpy':0x64df508,
          'panic_fmt':0x64df6b8,'slice_index_fail':0x64df570,
          'panic_on_ord_violation':0x64dfb58,'_Unwind_Resume':0x63f0a50}


def build():
    result={}
    negatives={'SpecFromIter':0x3dcbe40,'BTreeMap':0x387e760,
               'driftsort_main17':0x36f0d60,'5drift4sort17':drift}
    with tempfile.TemporaryDirectory(dir='work') as folder:
        subprocess.run(['rustc','--edition=2021','--crate-type=lib','-O','-Ccodegen-units=16',
                        '-Cllvm-args=-inline-threshold=250','--emit=obj','--out-dir',folder,
                        str(here/'promote.rs')],check=True)
        for obj in sorted(Path(folder).glob('*.o')):
            sections={}
            for line in run('objdump','-h',obj):
                f=line.split()
                if f and f[0].isdigit():
                    n,p=int(f[2],16),int(f[5],16)
                    sections[f[1]]=obj.read_bytes()[p:p+n]
            def records(section):
                return [line.split() for line in run('objdump','-r','-j',section,obj) if 'R_X86_64_' in line]
            for section,b in sections.items():
                if not section.startswith('.text.'):
                    continue
                for key in list(negatives):
                    if key in section and ('17' in key or '9from_iter17' in section):
                        addr=negatives.pop(key)
                        target=b''.join(i.bytes for i in decode(addr))
                        assert len(b)!=len(target)
                        print('extent mismatch',section,hex(addr),len(b),len(target),sha256(b).hexdigest())
                        print('object',b.hex())
                        print('target',target.hex())
                        for record in records(section):
                            print(*record)
                for token,a in names.items():
                    if token not in section:
                        continue
                    assert a not in result
                    refs=records(section)
                    print(obj.name,section,len(b),sha256(b).hexdigest())
                    print('object',b.hex())
                    placed=bytearray(b)
                    for pos,kind,expr in refs:
                        assert expr.endswith('-0x0000000000000004')
                        sym=expr.split('-')[0]
                        off=int(pos,16)
                        if kind=='R_X86_64_PC32':
                            dest={'.0':0x7c95f1,'.2':0x64840d0,'.3':0x64840e8}[sym[-2:]]
                            payload=sections[sym]
                            assert payload==raw(dest,len(payload))
                            print('data',hex(dest),payload.hex())
                            if sym.startswith('.data.'):
                                assert records(sym)==[['0000000000000000','R_X86_64_64','.rodata.str1.1']]
                                path=sections['.rodata.str1.1'][:95]
                                assert len(path)==95 and path==raw(slots[dest],95)
                                print('path',path)
                        else:
                            dest,=[v for k,v in bindings.items() if k in sym]
                            assert kind==('R_X86_64_GOTPCREL' if dest>=0x64df000 else 'R_X86_64_PLT32')
                        print(pos,kind,expr,hex(dest))
                        assert b[off:off+4]==bytes(4)
                        struct.pack_into('<i',placed,off,dest-4-a-off)
                    result[a]=(b,refs,bytes(placed))
    assert not negatives and result.keys()==set(names.values())
    return result


first=build()
assert first==build()
for a,(b,refs,placed) in first.items():
    target=b''.join(i.bytes for i in decode(a))
    print('target',target.hex())
    print('placed',placed.hex())
    assert placed==target and (b==target)==(not refs)
    assert placed[:-1]!=target
    for j in range(len(b)):
        wrong=bytearray(placed)
        wrong[j]^=1
        assert wrong!=target
    print('PASS',hex(a),len(b),'raw differences',sum(x!=y for x,y in zip(b,target)),
          'relocations',len(refs),'placed sha256',sha256(placed).hexdigest())
