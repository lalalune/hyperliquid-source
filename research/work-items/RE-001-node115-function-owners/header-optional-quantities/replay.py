"""RE-001 #11362. Static FDE and relocation checks for optional quantities."""
import re
import runpy
import struct
import sys
from pathlib import Path
from types import SimpleNamespace

here = Path(__file__).resolve().parent
sys.argv.append(str(here))
a = SimpleNamespace(**runpy.run_path(str(here.parent/'direct-amount/replay.py')))
src = here.parents[1]/'RE-002-node115-deps-wave-alloy-serde'
doc = (src/'census.json').read_bytes()
blob = (src/'bodies.bin').read_bytes()
print(src.name, a.sha(doc), a.sha(blob))
records = {r['start']:r for r in a.json.loads(doc)['records']}


def place(v, bindings, source=None):
    r = records[source or v]
    n = r['end']-r['start']
    off = r['source_offset']
    raw = blob[off:off+n]
    if not (a.sha(raw)==r['source_body_sha256']):
        raise AssertionError()
    print('extract',hex(r['start']),r['build'],r['symbol'],off,a.sha(raw),raw.hex())
    ins = a.body(v,n)
    a.trace(ins)
    target = a.image[v-4096:v-4096+n]
    out = bytearray(raw)
    for rel,dest in zip(r['relocations'],bindings,strict=True):
        k = rel['offset']
        i, = [i for i in ins if i.address+i.size==v+k+4]
        if i.mnemonic=='lea':
            kind = 2
            if not (a.ref(i)==dest and i.address+i.disp_offset==v+k):
                raise AssertionError()
        else:
            kind = 4
            if not (i.mnemonic in ('call','jmp') and i.address+i.imm_offset==v+k):
                raise AssertionError()
            if not (i.op_str==hex(dest) and dest in a.frames):
                raise AssertionError()
        if not ((rel['kind'],rel['width'],rel['addend'])==(kind,4,-4)):
            raise AssertionError()
        if not (raw[k:k+4]==bytes(4)):
            raise AssertionError()
        struct.pack_into('<i',out,k,dest-v-k-4)
        print('bind',hex(i.address),kind,hex(dest))
    if not (out==target):
        raise AssertionError()
    for j in range(n):
        bad = out.copy()
        bad[j] ^= 1
        if not (bad!=target):
            raise AssertionError()
    for rel,dest in zip(r['relocations'],bindings,strict=True):
        bad = out.copy()
        k = rel['offset']
        struct.pack_into('<i',bad,k,dest+1-v-k-4)
        if not (bad!=target):
            raise AssertionError()
    print('result',hex(v),sum(x==y for x,y in zip(raw,target)),n,len(bindings))
    return {i.address:i for i in ins}


def check(ix,pc,mnemonic,args):
    i = ix[pc]
    if not ((i.mnemonic,i.op_str)==(mnemonic,args)):
        raise AssertionError((hex(pc),i.op_str))
    return pc+i.size


def main():
    header = a.body(0x22daf00,1190)
    h = {i.address:i for i in header}
    a.trace(i for i in header if i.address<=0x22daf14 or 0x22db227<=i.address)
    check(h,0x22daf0e,'mov','r14, rsi')
    check(h,0x22daf0b,'mov','r15, rdx')
    check(h,0x22daf14,'movabs','r12, 0x8000000000000004')
    opt = 0x2967a00
    string = 0x25e8750
    edges = {0x2331ca0:opt}
    rows = [
        (0x22db227,0x22db245,0x233a610,0x5eaabb,'baseFeePerGas'),
        (0x22db277,0x22db292,0x233a5b0,0x5eaad7,'blobGasUsed'),
        (0x22db296,0x22db2b1,0x233acc0,0x5eaae2,'excessBlobGas'),
        (0x22db33b,0x22db355,0x2339fb0,0x5eab23,'slotNumber')]
    check(h,0x22db273,'lea','rdx, [r14 + 0x10]')
    check(h,0x22db292,'lea','rdx, [r14 + 0x20]')
    check(h,0x22db337,'add','r14, 0x30')
    for index,(pc,skip,v,key,name) in enumerate(rows):
        reg = 'r14' if index in (0,3) else 'rdx'
        pc = check(h,pc,'cmp',f'qword ptr [{reg}], 0')
        pc = check(h,pc,'je',hex(skip))
        pc = check(h,pc,'mov','rdi, rsp')
        pc = check(h,pc,'mov','rsi, r15')
        if reg=='r14':
            pc = check(h,pc,'mov','rdx, r14')
        edges[pc] = v
        pc = check(h,pc,'call',hex(v))
        pc = check(h,pc,'cmp','qword ptr [rsp], r12')
        if not (check(h,pc,'jne','0x22db394')==skip):
            raise AssertionError()
        f = place(v,[key,string,opt],0x4e0f510 if index==1 else None)
        if not (a.image[key:key+len(name)]==name.encode()):
            raise AssertionError()
        print('field',index*16,hex(key),name)
        check(f,v+24,'mov',f'edx, {hex(len(name))}')
        check(f,v+11,'cmp','byte ptr [rsi + 0xb], 0')
        check(f,v+15,'je',hex(v+49))
        check(f,v+43,'cmp','rax, 2')
        check(f,v+47,'jne',hex(v+65))
        check(f,v+49,'mov','rsi, r14')
        check(f,v+52,'mov','rdx, rbx')
        check(f,v+60,'jmp',hex(opt))
        edges[v+60] = opt
        # Equal-width names can be swapped without changing code shape.
        if len(name)==13:
            other = rows[2-index][3]
            if not (a.image[other:other+13]!=name.encode()):
                raise AssertionError()
            if not (key!=other and a.ref(f[v+17])!=other):
                raise AssertionError()
            print('rejected swapped key',hex(other))
    q = place(opt,[0x29fe9c0,0x231dc90,0x231e050])
    check(q,opt+14,'cmp','dword ptr [rsi], 1')
    check(q,opt+17,'jne','0x2967a28')
    check(q,opt+19,'mov','rax, qword ptr [rsi + 8]')
    check(q,opt+23,'mov','qword ptr [rsp], rax')
    check(q,opt+27,'mov','rsi, rsp')
    check(q,opt+33,'call','0x29fe9c0')
    check(q,opt+78,'mov','byte ptr [rax + rsi], 0xc0')
    legacy = a.body(0x2331bf0,623)
    a.trace(i for i in legacy if 0x2331c6a<=i.address<0x2331cb0)
    a.call(legacy,0x2331ca0,opt)
    for dest in (string,0x29fe9c0,0x231dc90,0x231e050):
        a.body(dest)
    found = {}
    section = a.elf.get_section_by_name('.text')
    data = section.data()
    for m in re.finditer(rb'[\xe8\xe9]',data[:-4]):
        pos = m.start()
        pc = section['sh_addr']+pos
        dest = pc+5+struct.unpack_from('<i',data,pos+1)[0]
        if dest in edges.values():
            found[pc] = dest
            print('rel32',hex(pc),hex(dest))
    if not (found==edges):
        raise AssertionError()


if __name__=='__main__':
    main()
