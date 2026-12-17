"""Compare freeze FDE and Rust symbol as paired paths, including both tree exits."""
import json
from pathlib import Path
import struct
import sys
import tempfile
from collections import Counter

P = Path(__file__).resolve().parent
sys.path.insert(0, str(P.parent/'freeze-switch'))
import replay as r
from replay import v, VA

MD = v.capstone.Cs(v.capstone.CS_ARCH_X86,v.capstone.CS_MODE_64)
MD.detail = True


def decode(body):
    ins = {i.address:i for i in MD.disasm(body,0)}
    assert sum(i.size for i in ins.values()) == len(body)
    return ins


def graph(target, rust, bindings):
    t,s = decode(target), decode(rust)
    seen = {}
    covered = [set(),set()]
    todo = [(0,0)]
    while todo:
        a,b = todo.pop()
        if (a,b) in seen:
            continue
        x,y = t[a], s[b]
        u,w = a+x.size,b+y.size
        left,right = [a],[b]
        rule = 'raw'
        edges = [(u,w)]
        if x.mnemonic == 'nop':
            rule,edges,right = 'alignment',[(u,b)],[]
        elif y.mnemonic == 'nop':
            rule,edges,left = 'alignment',[(a,w)],[]
        elif x.mnemonic=='jmp' and x.operands[0].type==2:
            rule,edges,right = 'jump',[(x.operands[0].imm,b)],[]
        elif y.mnemonic=='jmp' and y.operands[0].type==2:
            rule,edges,left = 'jump',[(a,y.operands[0].imm)],[]
        elif a==b==0x3e:
            left,right = [a,0x45,0x4a],[b,0x42,0x49]
            assert [t[i].size for i in left]==[7,5,4] and [s[i].size for i in right]==[4,7,5]
            assert [t[i].op_str for i in left]==['rdx, [r14 + 0x90]', 'qword ptr [rsp + 0x20], rdx','r13, qword ptr [rcx + 8]']
            assert [s[i].op_str for i in right]==['r13, qword ptr [rcx + 8]', 'rcx, [r14 + 0x90]', 'qword ptr [rsp + 0x20], rcx']
            assert [t[i].mnemonic for i in left]==['lea','mov','mov']
            assert [s[i].mnemonic for i in right]==['mov','lea','mov']
            rule,edges='spot base and tree height',[(0x4e,0x4e)]
        elif (a,b)==(0x123,0xdd):
            left,right=[a,0x126,0x129],[b,0xe0,0x12e,0x131]
            assert y.bytes==t[0x126].bytes and x.bytes==s[0x12e].bytes
            assert t[0x129].bytes==s[0x131].bytes
            assert (s[0xe0].mnemonic,s[0xe0].op_str)==('jmp','0x12e')
            rule,edges='empty descent resets',[(0x12b,0x133)]
        elif (a,b)==(0x260,0x270):
            left,right=[a,0x263],[b,0x273]
            assert x.bytes==s[0x273].bytes and y.bytes==t[0x263].bytes
            rule,edges='independent cursor moves',[(0x266,0x276)]
        elif (a,b)==(0x268,0x278):
            left,right=[a,u],[b,w]
            assert (x.mnemonic,x.op_str,y.mnemonic,y.op_str)==('cmp','rax, 1','test','al, 1')
            assert (t[u].mnemonic,s[w].mnemonic)==('jne','je')
            assert all((z==1)==bool(z&1) for z in (0,1))
            rule='spot on valid market words'
            edges=[(t[u].operands[0].imm,s[w].operands[0].imm),(u+t[u].size,w+s[w].size)]
        elif x.mnemonic=='jmp':
            assert x.bytes==y.bytes and x.op_str in ('rcx','rdi')
            rule='shared switch'
            edges=list(zip([i-VA for i in v.TABLES[r.TABLE]],bindings['jumps']))
        elif x.mnemonic.startswith('j'):
            assert y.mnemonic.startswith('j') and x.operands[0].type==y.operands[0].type==2
            taken,other=x.operands[0].imm,y.operands[0].imm
            if x.mnemonic==y.mnemonic:
                rule,edges='branch',[(taken,other),(u,w)]
            else:
                assert {x.mnemonic,y.mnemonic}=={'jb','jae'}
                rule,edges='inverted unsigned',[(taken,w),(u,other)]
        elif 'rip' in x.op_str:
            assert x.bytes[:-4]==y.bytes[:-4] and y.bytes[-4:]==bytes(4)
            p = bindings['fields'][str(w-4)]
            assert p==[u-4,VA+u+x.disp] and x.disp_offset==x.size-4
            rule='bound RIP field'
            if p[1]==0x64df830:
                edges=[]
        else:
            assert x.bytes==y.bytes,(hex(a),hex(b),x.op_str,y.op_str)
            if x.mnemonic=='ret':
                edges=[]
        for out,seq in zip(covered,[left,right]):
            out.update(seq)
        seen[a,b]=[left,right,rule,edges]
        todo.extend(edges)
    gaps=[]
    for ins,used in zip([t,s],covered):
        extra=sorted(ins.keys()-used)
        assert all(ins[k].mnemonic in ('nop','ud2') for k in extra)
        gaps.append(extra)
    return dict(paths=list(seen.values()),unreached=gaps,
                reached=list(map(len,covered)),total=[len(t),len(s)])


def locations(im,obj,rel):
    data={s['name']:v.part(obj,s) for s in v.sections(obj)}
    sections=v.sections(obj)
    symbols=list(struct.iter_unpack('<IBBHQQ',data['.symtab']))
    wanted={0x64768d8,0x642fbc0,0x64df830,0x64e7a88,0x64dfb50}
    dyn={va:(i,add) for va,i,add in struct.iter_unpack('<QQq',v.part(im.blob,im.named['.rela.dyn'])) if va in wanted}
    assert dyn[0x64df830]==(8,0x1680c10) and dyn[0x64e7a88]==(8,0x3c48920)
    i,add=dyn[0x64dfb50]
    sym=struct.unpack_from('<I',v.part(im.blob,im.named['.dynsym']),24*(i>>32))[0]
    assert i&0xffffffff==6 and add==0 and v.string(v.part(im.blob,im.named['.dynstr']),sym)=='memcmp'
    assert im.exact_fde(0x1680c10)==(0x1680c10,0x1680c29)
    assert im.exact_fde(0x3c48920)==(0x3c48920,0x3c48b31)
    panic=v.read(im,0x1680c10,25)
    msg=v.read(im,v.signed_target(0x1680c10,panic,10),43)
    assert msg==b'called `Option::unwrap()` on a `None` value'
    rows=[]
    for index,va in [(4,0x64768d8),(6,0x642fbc0)]:
        sec=rel[index][3]
        off,i,add=struct.unpack('<QQq',data['.rela'+sec])
        assert off==0 and i&0xffffffff==1 and dyn[va][0]==8
        pool=data[sections[symbols[i>>32][3]]['name']]
        a,b=v.read(im,va,24),data[sec]
        def loc(raw,read):
            zero,n,line,col=struct.unpack('<QQII',raw)
            assert zero==0
            return [read(n).decode(),line,col]
        x=loc(a,lambda n:v.read(im,dyn[va][1],n))
        y=loc(b,lambda n:pool[add:add+n])
        if index==6:
            assert x==y and x[0].endswith('/btree/navigate.rs') and x[1:]==[534,47]
        else:
            assert x==['l1/src/spot_meta.rs',119,33] and y[0]=='model.rs'
        rows.append([va,x,y,a.hex(),b.hex()])
    return dict(dynamic=dyn,panic_hex=panic.hex(),message=msg.decode(),locations=rows)


def main():
    im=v.load_image()
    assert im.exact_fde(VA)==(VA,VA+1019)
    t=v.read(im,VA,1019)
    with tempfile.TemporaryDirectory() as temp:
        d=Path(temp)
        s,rel,jumps=r.build(d)
        assert s==bytes.fromhex((r.Q/'compiler.hex').read_text())
        obj=(d/'root.o').read_bytes()
        data=locations(im,obj,rel)
    ops=r.check(t,v.read(im,r.TABLE,20),s,rel,jumps)
    binding=dict(fields={str(p[0]):[va-VA,dest] for p,(va,dest) in zip(rel,ops)},jumps=jumps)
    out=graph(t,s,binding)
    print('RE-010 #115',v.SHA256,'ELF/Rust reached',out['reached'],'of',out['total'])
    print(Counter(row[2] for row in out['paths']))
    bad=[]
    for n,points in enumerate([[0x45,0xd9,0x126,0x263,0x26c,0x292,0x355,0x3e0],
                               [0x42,0xe9,0x131,0x270,0x278,0x2a0,0x365,0x3eb]]):
        for pos in points:
            args=[t,s]
            args[n]=v.mutate(args[n],pos)
            try:
                graph(*args,binding)
            except (AssertionError,KeyError,IndexError):
                bad.append([n,pos])
            else:
                raise ValueError(n,hex(pos))
    for field in binding['fields']:
        changed=json.loads(json.dumps(binding))
        changed['fields'][field][1]^=1
        try:
            graph(t,s,changed)
        except AssertionError:
            bad.append([2,int(field)])
        else:
            raise ValueError(field)
    print('rejected',len(bad),'single-bit changes')
    out.update(target=v.SHA256,va=VA,target_hex=t.hex(),rust_sha256=v.digest(s),
               bindings=binding,data=data,controls=bad)
    (P/'paths.json').write_text(json.dumps(out,separators=(',',':'))+'\n')


if __name__=='__main__':
    main()
