"""Check four complete sequence adapters and trace the msc scratch tail."""
import hashlib
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'locus-sequence-pdl'))
from place import caller, image, path, place, save
from compare import rip


def span(lo,hi):
    while lo<hi:
        i=ops[lo]
        print(hex(lo),i.bytes.hex(),i.mnemonic,i.op_str)
        lo+=i.size
    assert lo==hi


def dest(p):
    assert ops[p].mnemonic=='call'
    return ops[p].operands[0].imm


bodies=[]
rows=bytearray()
count=0
for root,gate,u,m,ua_map,msc_map,ua_store,msc_store,copy in [
 (0x1f7e100,0x1f806bb,0x1f810db,0x1f81b97,0x1f7ede9,0x1f7ecb2,0x1f81d5b,0x1f81ebb,0x1f7f20d),
 (0x4112920,0x4114ea3,0x41158db,0x41163a7,0x41135e5,0x41134e0,0x411656b,0x41166cb,0x4113a0a),
]:
    ops=caller(root)
    for site,other,src,symbol in [(u,ua_map,'body','3uar'),(m,msc_map,'msc','3msc')]:
        shutil.copyfile('work/'+src+'-1.o','work/seq-1.o')
        span(site-13,site+5)
        span(other,other+5)
        start=dest(site)
        bodies.append((start,place(symbol,start,dict(more=dest(gate),value=dest(other)))))
    span(u+5,u+0x74)
    join=ops[u+0x5c].operands[0].imm
    span(join,join+0x45)
    blp=caller(dest(join+0x25))
    for i in blp.values():
        print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
    assert blp[dest(join+0x25)+0x15].operands[0].imm==dest(gate)
    assert blp[dest(join+0x25)+0x75].operands[1].imm==2
    present=ops[join+0x43].operands[0].imm
    miss=path(ops,present,'je')[-1].operands[0].imm
    assert path(ops,miss,'call')[-2].operands[1].imm==8
    span(ua_store,ua_store+32)
    span(m+5,msc_store+0x8c)
    base=path(ops,copy,'call')[1].disp
    ua=ops[ua_store+16].disp-base
    ms=ops[msc_store+8].disp-base
    assert (ua,ms)==(0x9f8,0xa38)
    # On absence the helper writes its entire niche into result+0.
    helper=caller(dest(m))
    tag=helper[dest(m)+15].operands[1].imm & ((1<<64)-1)
    assert tag==0x8000000000000001
    assert helper[dest(m)+0x71].op_str=='qword ptr [rbx], r15'
    scratch=ops[m-13].disp
    assert scratch==0x338
    assert ops[m+0xab].operands[0].imm==m+0x100
    assert ops[m+0xfe].operands[0].imm==m+0x11d
    # Exclude the present arm. Check direct writes and all intervening
    # copy destinations up to the two final scratch loads.
    code=[i for p,i in ops.items() if m<p<msc_store+0x6f and not m+0x100<=p<m+0x11d]
    calls=[]
    for i in code:
        if i.mnemonic=='call':
            assert i.op_str=='r13' and dst>=base
            calls.append(hex(dst))
        elif i.mnemonic=='lea' and i.op_str.startswith('rdi, [rsp'):
            dst=i.disp
        elif i.op_str.startswith('r13, [rip'):
            assert rip(i)==0x64df508
        elif i.operands and i.operands[0].type==3:
            op=i.operands[0]
            assert i.reg_name(op.mem.base)=='rsp'
            assert i.disp+op.size<=scratch or i.disp>=scratch+5
    assert len(calls)==4
    print('copy destinations',calls)
    assert [ops[msc_store+k].disp for k in (0x6f,0x76,0x7d,0x85)]==[scratch,base+ms+59,scratch+4,base+ms+63]
    default=bytearray(64)
    default[8]=ops[m+0xb8].operands[1].imm
    default[32:40]=image.read(rip(ops[m+0xc5]),8)
    default[59:]=tag.to_bytes(8,'little')[:5]
    print('default',default.hex())
    for tag,name in enumerate([b'Local',b'Sandbox',b'Testnet',b'Mainnet']):
        for flag in [0,1]:
            for supplied in [0,1]:
                for seed in range(32):
                    data=b',"'+name+b'",'+[b'false',b'true'][flag]+b',0'*8+[b' ]',b', 1]'][supplied]
                    inputs=hashlib.shake_256(bytes([seed])).digest(96)
                    want=bytearray([0x55])*0xba0
                    want[ua:ua+32]=inputs[:32]
                    want[ms:ms+64]=inputs[32:] if supplied else default
                    want[0xb98]=flag
                    want[0xb9a]=tag
                    rows.extend(bytes([len(data)])+data+inputs+want)
                    count+=1
save(bodies)
subprocess.run(['work/slots'],input=rows,check=True)
print('matched',count,hashlib.sha256(rows).hexdigest())
for offset in [ua,ms,ms+32,*range(ms+59,ms+64),0xb98,0xb9a]:
    bad=rows.copy()
    bad[1+rows[0]+96+offset]^=1
    p=subprocess.run(['work/slots'],input=bad,capture_output=True)
    assert p.returncode and b'assertion' in p.stderr
    print('rejected',hex(offset))
