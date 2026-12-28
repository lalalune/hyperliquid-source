"""Read the 92 caller FDEs and track success and rejection separately."""
from pathlib import Path
import csv
import json
import struct
import sys

P=Path(__file__).resolve().parent
sys.path.insert(0,str(P.parent))
import verify as v

md=v.capstone.Cs(v.capstone.CS_ARCH_X86,v.capstone.CS_MODE_64)
md.detail=True


def reg(i,op):
    assert op.type==1
    return i.reg_name(op.reg)


def disp(i,op,base):
    assert op.type==3 and i.reg_name(op.mem.base)==base and not op.mem.index
    return op.mem.disp


def arguments(code):
    args={}
    for i in code:
        if i.mnemonic not in ('lea','mov') or i.operands[0].type!=1:
            continue
        dst,src=i.operands
        name=reg(i,dst)
        if name in ('rdi','rcx','rdx'):
            if i.mnemonic=='lea':
                args[name]=disp(i,src,'rsp')
            else:
                assert reg(i,src)=='rsp'
                args[name]=0
        if name=='rsi':
            assert i.mnemonic=='mov'
            args[name]=reg(i,src)
    return args['rdi'],args['rdx'],args['rcx'],args['rsi']


def trace(code,err):
    j=4
    assert code[j].mnemonic=='call' and code[j].op_str=='0x2c202b0'
    assert code[-1].mnemonic=='call' and code[-1].op_str=='0x2c206b0'
    out,key,keys,ctx=arguments(code[:j])
    cmp=code[j+1]
    assert cmp.mnemonic=='cmp' and cmp.operands[0].size==2
    assert disp(cmp,cmp.operands[0],'rsp')==out and cmp.operands[1].imm==418
    n=j+2
    if code[n].mnemonic=='mov':
        n+=1
    assert code[n].mnemonic=='jne' and code[n].operands[0].imm==err[0].address
    assert err[0].address>code[-1].address
    ok=code[n+1:-1]
    assert all(i.mnemonic in ['mov','movaps','movdqa','lea','movzx','xor','test','sete'] for i in ok)
    dest,copy,again,context=arguments(ok)
    assert (dest,again,context)==(out,keys,ctx) and key!=copy
    # Follow the 4-byte tail and 16-byte head through their actual registers.
    moves=[i for i in ok if i.mnemonic.startswith('mov') and
           any(o.type==3 and o.size in (4,16) for o in i.operands)]
    assert len(moves)==4
    for a,b,delta,size in [(moves[0],moves[1],16,4),(moves[2],moves[3],0,16)]:
        assert reg(a,a.operands[0])==reg(b,b.operands[1])
        assert a.operands[1].size==b.operands[0].size==size
        assert disp(a,a.operands[1],'rsp')==key+delta
        assert disp(b,b.operands[0],'rsp')==copy+delta
    live={}
    written={}
    tag=err[14]
    assert tag.mnemonic=='mov' and tag.operands[0].size==1 and tag.operands[1].imm==15
    reply=tag.reg_name(tag.operands[0].mem.base)
    assert disp(tag,tag.operands[0],reply)==0
    for i in err[:14]:
        assert i.mnemonic in ('movaps','movdqa')
        a,b=i.operands
        assert a.size==b.size==16
        if a.type==1:
            live[reg(i,a)]=disp(i,b,'rsp')-out
        else:
            written[disp(i,a,reply)]=live.pop(reg(i,b))
    assert not live and written=={16+x:x for x in range(0,112,16)}
    return dict(result=out,user=key,selection=keys,context=ctx,owned=copy,
                reply=reply,freeze=code[j].address,second=code[-1].address,
                rejection=err[0].address)


def main():
    im=v.load_image()
    print('RE-010 #115',v.SHA256)
    rows=[]
    for row in csv.DictReader((P.parent/'calls.tsv').open(),delimiter='\t'):
        start,end=[int(row[k],16) for k in ('start','end')]
        assert im.exact_fde(start)==(start,end)
        raw=v.read(im,start,end-start)
        assert v.digest(raw)==row['sha256']
        ins=list(md.disasm(raw,start))
        j,k=[i for i,x in enumerate(ins) if x.mnemonic=='call' and x.op_str in ('0x2c202b0','0x2c206b0')]
        branch,=[x for x in ins[j+1:k] if x.mnemonic=='jne']
        l=next(i for i,x in enumerate(ins) if x.address==branch.operands[0].imm)
        code,err=ins[j-4:k+1],ins[l:l+15]
        result=trace(code,err)
        buf=[b''.join(x.bytes for x in block) for block in [code,err]]
        controls=[]
        for idx,pos in [(0,ins[j+1].address+ins[j+1].size-1-code[0].address),
                        (0,branch.address+branch.size-1-code[0].address),
                        (1,err[0].size-1),(1,len(buf[1])-1)]:
            changed=[code,err]
            changed[idx]=list(md.disasm(v.mutate(buf[idx],pos),changed[idx][0].address))
            try:
                trace(*changed)
            except (AssertionError,IndexError,KeyError):
                controls.append([idx,pos])
            else:
                raise ValueError(row['arm'],idx,pos)
        result.update(arm=int(row['arm']),start=start,end=end,entry=code[0].address,
                      success_hex=buf[0].hex(),reject_hex=buf[1].hex(),controls=controls)
        rows.append(result)
    assert sorted(x['arm'] for x in rows)==list(range(92))
    converters=[]
    for base,table in [(0x25f77a0,0x5f0510),(0x46de430,0x7d7b94),(0x4e4c690,0x9179b8)]:
        addr=table+366*4
        raw=v.read(im,addr,4)
        assert table+struct.unpack('<i',raw)[0]==base+0x9a
        converters.append([addr,raw.hex(),base+0x9a])
    msg=v.read(im,0x7ddf75,29).decode()
    assert msg=='User actions frozen for token'
    (P/'calls.json').write_text(json.dumps(dict(target=v.SHA256,rows=rows,
        converters=converters,message=msg),separators=(',',':'))+'\n', encoding="utf-8")
    print(len(rows),'success and rejection paths;',sum(len(r['controls']) for r in rows),'mutations rejected')
    print(converters,msg)


if __name__=='__main__':
    main()
