"""RE-012. From admission to the state thread, post-join checks and cleanup."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys
import capstone as cs

HERE=Path(__file__).resolve().parent
PRIOR=HERE.parent/'RE-012-node115-gossip-state-admission'
sys.path.insert(0,str(PRIOR))
from verify import Slice, project, load_image, SHA256, read, digest, require, resolve_import
from lanes import Lanes, FIRST, LAST, BLOB, HEIGHT, STACK, OUT

SLOTS={
    0x64e7388:0x56467d0,0x64e73a0:0x3c13610,0x64e9630:0x3c2e860,0x64e7820:0x41c5140,
    0x64e1580:0x5c87b50,0x64512a0:0x2df6070,0x64512b8:0x2dd68b0,0x64e86b0:0x4d99190,
    0x64e0928:0x1500a60,0x64df510:0x160b3a0,0x64df518:0x160bcd0,0x64df6f0:0x1680500,
}
IMPORTS={0x64ec838:'pthread_create',0x64e1590:'pthread_join',0x64dfe50:'pthread_detach',
         0x64df508:'memcpy'}
REF={
    0x2ad8f28:0x2d46f90,0x2ad8f40:0x2adc38a,0x2adc392:0x5eae93,
    0x2d47313:0x64512a0,0x2d47353:0x64e1580,0x5c87c2b:0x64ec838,
    0x2dd6913:0x64e86b0,0x2dd697f:0x2df1e80,0x2dd6ab3:0x2dd6972,
    0x4d991d5:0x4bacee0,0x4d991df:0x4d991ea,0x4d991e8:0x4d99233,
    0x2ad8fcb:0x25d3e50,0x2ad9e74:0x2ada0fe,0x2ada121:0x64dfe50,
    0x2ad9e93:0x25d3e50,0x2ad9fcc:0x64e7388,0x564680d:0x64e1590,0x5646815:0x5646f02,
    0x56468fd:0x56469a5,0x56469f3:0x5646aa2,0x5646a09:0x5646b07,0x5646a27:0x59ffa30,
    0x5646a41:0x5646f73,0x5646ba2:0x64e73a0,0x3c13665:0x64e9630,0x3c13689:0x64df508,
    0x5646bb7:0x5646c37,0x5646bdb:0x4e46090,0x5646bf0:0x64e7820,
    0x4e46129:0x4e34ce0,0x4e461c9:0x4e34ce0,
    0x41c51a5:0x41444a0,0x41c5211:0x41c6110,0x41c5387:0x64df510,0x41c539a:0x64df518,
    0x5646cad:0x5646df7,0x5646cee:0x5642360,0x5646ec1:0x64df508,
    0x2ad9fdd:0x2ada41c,0x2ada369:0x44bbe7,0x2ada3d2:0x64e0928,0x2ada3da:0x2ada414,
    0x2ada3ec:0x4659e8,0x2ada402:0x1561530,0x2ada40a:0x2ada414,
    0x564ad77:0x92882c,0x564af06:0x43d210,0x564b0f9:0x433cbd,0x564ae3f:0x432ea8,
    0x564aee4:0x5616370,0x564b0d7:0x57d1030,0x564ae1d:0x53d55c0,
    0x53d55e3:0x924efc,0x53d5630:0x57d1260,0x57d104f:0x9362b4,
    0x57d10a5:0x5bb77e0,0x57d1273:0x5bb77e0,0x57d10b1:0x9400d5,0x57d1286:0x9400d5,
    0x5bb77fe:0x9400ac,0x5bb7842:0x5bb92e0,0x5bb7854:0x459170,0x5bb92ea:0x455d40,
    0x5bb9338:0x64dfa00,
}
SPANS="""
2ad7c98-2ad7ce1 2ad83e1-2ad83e9 2ad8479-2ad847e 2ad8648-2ad8679
2ad8d1c-2ad8f6a 2adc38a-2adc3b4 2ad9e54-2ad9ff9 2ada0fe-2ada162 2ada369-2ada440
2d46f90-2d46fc8 2d47212-2d473a4 5c87c19-5c87c33 4e46090-4e460c1
41c5387-41c539a 5646f02-5646f7a
"""
WHOLE=[0x2dd68b0,0x4d99190,0x56467d0,0x3c13610,0x564ad60,
       0x53d55c0,0x57d1030,0x57d1260,0x5bb77e0,0x5bb92e0]


def static():
    im=load_image()
    s=Slice(im)
    # Use the earlier request and reply projections, including the two
    # different layouts for the same +508 bytes. Reset the export selection.
    previous=project(s)
    s.chosen.clear()
    md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
    md.detail=True
    starts={im.fde(pc)[0] for pc in REF}|set(WHOLE)|{0x4bacee0,0x59ffa30}
    for start in sorted(starts):
        _,end=im.exact_fde(start)
        raw=read(im,start,end-start)
        if start not in s.code:
            ops=list(md.disasm(raw,start))
            require(sum(o.size for o in ops)==end-start,'decode')
            s.code.update({o.address:o for o in ops})
            s.fdes[hex(start)]=dict(end=hex(end),offset=im.offset(start),sha256=digest(raw))
        if start in WHOLE:
            s.chosen.update(a for a in s.code if start<=a<end)
    for term in SPANS.split():
        s.span(*(int(x,16) for x in term.split('-')))
    for pc,dest in REF.items():
        require(s.ref(pc)==dest,hex(pc))
    rela=im.relative()
    for slot,dest in SLOTS.items():
        require(rela[slot]==dest,hex(slot))
    for slot,name in IMPORTS.items():
        require(resolve_import(im,slot,'.rela.dyn',6)==name,name)
    require(read(im,0x5eae93,s.imm(0x2adc3af))==b'failed to spawn thread','spawn panic')
    require(struct.unpack('<QQ',read(im,0x64512a8,16))==(64,8),'closure layout')
    require(s.imm(0x2d472be)==64 and s.op(0x2d47221).disp==
            s.imm(0x2d46f9a)+7*8==0x260,'stack argument')
    require(s.op(0x2ad8f0c).op_str=='qword ptr [rsp], r15' and
            s.op(0x2ad8da1).disp==0x220 and s.op(0x2dd68ee).disp==0x28 and
            s.op(0x2dd690e).disp==0x70,'serialized vector')
    require(s.imm(0x4d991da)==9 and s.imm(0x4d991e1)==s.imm(0x56469ef)==0x44 and
            s.imm(0x4d99231)==0x38,'decode')
    require(s.imm(0x2dd6aa9)==s.imm(0x56468ee)==-(1<<63) and
            s.op(0x2dd69b9).disp==s.op(0x564685c).disp==0x58,'panic discriminator')
    require(s.op(0x2ad9eba).disp==0x460 and s.op(0x2ad9ec1).disp==s.op(0x2ad8679).disp==0x959
            and s.op(0x2ad9ec8).disp==0x508 and s.op(0x2ad9ecf).disp==0x518,'join sources')
    require(s.op(0x56469fe).disp==0x28 and s.op(0x5646ba8).disp==0xb9a
            and s.imm(0x5646bc9)==1 and s.imm(0x5646cf3)==s.imm(0x3c1367e)==0x42c8,'builder')
    require(s.op(0x5646b0c).disp==8 and s.op(0x5646b10).disp==16 and
            s.op(0x5646cc8).disp==1 and s.op(0x5646cd9).disp==33,'error pairs')
    require([s.op(pc).mnemonic for pc in (0x5646c93,0x5646c9c,0x5646ca0,0x5646ca4)]==
            ['pcmpeqb','pcmpeqb','pand','pmovmskb'] and s.imm(0x5646ca8)==65535,'all lanes')
    require(s.op(0x5646ef0).disp==8 and s.op(0x5646ef4).disp==48 and s.imm(0x5646eb9)==176
            and s.imm(0x5646ef8)==s.imm(0x2ad9fd5)==s.imm(0x2ad9e70)==0x44,'handoff')
    require(s.op(0x2ad9e88).disp+8==s.op(0x2ada3c2).disp and
            s.op(0x2ada3c7).disp==0x60 and read(im,s.ref(0x2ada3ec),s.imm(0x2ada3fb))==b'remove_dir'
            and s.op(0x2ada412).op_str=='qword ptr [rcx]' and
            s.op(0x2ada414).disp==s.op(0x2ad9fa6).disp,'cleanup and original tag')
    return s,starts,previous


def lanes(s):
    # Non-zero octets represent distinct source bytes. See the prior packet
    # for selected basic blocks, operand conventions and the label ranges.
    t=Lanes(s.span)
    t.put(OUT,0x448,BLOB+HEIGHT)
    t.put(OUT,0x508,LAST)
    t.put(OUT,0x57,b'Z')
    t.run(0x2ad7c98,0x2ad7c98)
    t.run(0x2ad7ce1,0x2ad7ce1)
    t.run(0x2ad83e1,0x2ad83e1)
    t.run(0x2ad8479,0x2ad847e)
    t.run(0x2ad8648,0x2ad864d)
    t.run(0x2ad8675,0x2ad8679)
    t.alias['rcx']=(OUT,0x448)
    t.run(0x2ad8ee1,0x2ad8ef1)
    t.expect(STACK,0x220,BLOB)
    t.run(0x2ad9eba,0x2ad9ede)
    t.expect(STACK,0x90,LAST)
    require(t.reg['rdx']==HEIGHT and t.reg['rcx'][0]==ord('Z'),'join arguments')
    t.run(0x2ad9eed,0x2ad9f5f)
    t.expect(STACK,0x350,t.get(OUT,0x468,128))
    # The spawn shim copies the closure to heap storage. Its dispatcher
    # forwards the captured byte vector to the decoder through RSI.
    u=Lanes(s.span)
    u.put('rdx',0,t.get(STACK,0x220,24))
    u.run(0x2d47229,0x2d47238)
    u.run(0x2d472d2,0x2d472f5)
    u.expect('rax',0x28,BLOB)
    v=Lanes(s.span)
    v.put('rax',0,u.get('rax',0x28,24))
    v.run(0x2dd68f2,0x2dd6901)
    v.expect(STACK,0x70,BLOB)
    # Normal decode, including return of the serialized bytes next to
    # the worker's result. The discriminator is the capacity or a niche.
    v.put(OUT,0,BLOB)
    v.run(0x4d99233,0x4d9923e)
    v.expect('r14',0x48,BLOB)
    v.put(STACK,0xd8,v.get('r14',0x48,24))
    v.put(STACK,0x98,HEIGHT) # distinct label for decoded pointer
    v.run(0x2dd6919,0x2dd696c)
    v.run(0x2dd6984,0x2dd69c3)
    v.expect('r12',0x58,BLOB)
    v.expect('r12',0x18,HEIGHT)
    # Successful join retains the vector descriptor, full evidence
    # record, height and built value separately.
    w=Lanes(s.span)
    w.put('rax',0,v.get('r12',0,0x70))
    w.run(0x564685c,0x564685c)
    w.run(0x5646870,0x5646870)
    w.run(0x56468b5,0x56468be)
    w.run(0x56469f9,0x56469f9)
    w.run(0x5646bd6,0x5646bd6)
    w.run(0x5646baf,0x5646baf)
    w.run(0x5646e0f,0x5646e24)
    w.expect(STACK,0x90,BLOB)
    w.put('rax',0,bytes(range(1,129)))
    w.run(0x5646e31,0x5646e8a)
    w.expect(STACK,0xa8,bytes(range(1,129)))
    # Follow the two compared digest arrays on the unequal arm.
    w.put(STACK,0x180,FIRST)
    w.put('rbx',0,t.get(STACK,0x90,32))
    w.run(0x5646cb3,0x5646cc8)
    w.run(0x5646cd2,0x5646cde)
    w.expect('r13',1,FIRST+LAST)
    return dict(join_bytes=w.get(STACK,0x90,24).hex(),error_bytes=w.get('r13',1,64).hex())


def formats(s):
    def data(pc,n):
        return read(s.im,s.ref(pc),n)
    def template(pc):
        # Two ordinary arguments separated by fixed string pieces.
        raw=data(pc,56)
        n=raw[0]
        k=raw[n+2]
        end=n+k+5
        require(raw[n+1]==192 and raw[end-2:end]==b'\xc0\0','two placeholders')
        return raw[1:n+1].decode()+'{}'+raw[n+3:end-2].decode()+'{}'
    outer=s.ref(0x564ad77)
    tags={0x38:0x564b16a,0x3a:0x564aec8,0x3b:0x564b0bb,0x3c:0x564ae01,0x42:0x564b064,0x43:0x564b09e}
    for tag,dest in tags.items():
        require(s.table(outer,tag-s.imm(0x564ad67))==dest,'display arm')
    strings={tag:data(addr+11,s.imm(addr+18)).decode() for tag,addr in tags.items()
             if tag in (0x38,0x42,0x43)}
    strings.update({0x3a:template(0x564af06),0x3b:template(0x564b0f9),0x3c:template(0x564ae3f)})
    names={0x3b:data(0x57d104f,s.imm(0x57d1056)).decode(),0x3c:data(0x53d55e3,s.imm(0x53d55ea)).decode()}
    # The wrappers take the single-line branch with default flags.
    for left,right in ((0x53d5612,0x53d56cf),(0x57d1080,0x57d1161)):
        require(data(left,1)+data(right,1)==b'()','tuple')
    flags=data(0x57d1286,6)
    spec=data(0x5bb7854,8)
    require(flags==data(0x57d10b1,6)==b'\xc1\x20\0\x80\x60\0' and
            flags[3]&s.imm(0x5bb77f1) and spec==b'\xc3\x20\0\0\x69\2\0\0','format spec')
    prefix=data(0x5bb77fe,s.imm(0x5bb7805))
    alphabet=data(0x5bb92ea,16)
    require(s.imm(0x5bb7868)==32 and s.ref(0x5bb786c)==0x5bb7830 and
            s.imm(0x5bb9303)==4 and s.imm(0x5bb9306)==15 and prefix==b'0x'
            and alphabet==b'0123456789abcdef','bytes in order')
    words=[bytes([alphabet[i>>4],alphabet[i&15]]) for i in range(256)]
    def message(tag,*args):
        if tag in names:
            def render(value):
                require(len(value)==32,'length')
                return names[tag]+'('+(prefix+b''.join(words[x] for x in value)).decode()+')'
            args=tuple(map(render,args))
        return strings[tag].format(*args)
    return message,dict(templates={hex(k):v for k,v in strings.items()},
                        names={hex(k):v for k,v in names.items()},flags=flags.hex(),spec=spec.hex(),
                        prefix=prefix.hex(),digits=alphabet.hex())


def reference(folder):
    leaf=bytes(i*7+9 for i in range(32))
    pre=b'\xd9\x420x'+leaf.hex().encode()
    result={}
    for height,body in [(0,pre),((1<<64)-1,bytes([0x91,0x92,58])+pre)]:
        root=subprocess.check_output([folder/'probe','--reference'],input=body,timeout=30)
        result[height]=dict(input=body.hex(),digest=root.decode().strip())
    return result


def traces(s,roots,message,flip=None):
    def take(pc,equal):
        op=s.op(pc)
        require(op.mnemonic in ('je','jne'),'condition')
        return (equal==(op.mnemonic=='je'))^(flip==pc)
    ok=s.imm(0x5646ef8)
    for height,record in roots.items():
        gates='M' if height else 'LR'
        actual=bytes.fromhex(record['digest'])
        for mode in range(39):
            for flag in range(4):
                result=''
                events='DO'
                # Keep the page-level decisions at their previous boundary.
                failed=mode in (37,38)
                if take(0x2ad9e74,not failed):
                    result='empty kv batch' if mode==37 else 'open'
                    events+='D'+('R' if flag!=1 else '')
                else:
                    events+='KFM'
                    decoded=0 if mode==1 else s.imm(0x4d991da)
                    tag=s.imm(0x4d99231) if take(0x4d991df,decoded==9) else s.imm(0x4d991e1)
                    args=()
                    state_height=(height+(mode==3))&((1<<64)-1)
                    if not take(0x56468fd,mode==2):
                        tag=s.imm(0x564699b)
                    elif take(0x56469f3,tag==ok):
                        tag=s.imm(0x4d99231)
                    elif take(0x5646a09,state_height==height):
                        tag=s.imm(0x5646b07)
                        args=(state_height,height)
                    else:
                        events+='B'
                        if take(0x5646bb7,mode!=4):
                            tag=s.imm(0x5646c37)
                        else:
                            events+='C'
                            quorum=bytearray(actual)
                            if 5<=mode<=36:
                                quorum[mode-5]^=1
                            a=[int(x==y) for x,y in zip(actual,quorum)]
                            mask=sum((a[i]&a[i+16])<<i for i in range(16))
                            tag=ok if take(0x5646cad,mask==s.imm(0x5646ca8)) else s.imm(0x5646ccd)
                            args=(actual,quorum)
                        if tag!=ok:
                            events+='X'
                    result='accepted' if tag==ok else message(tag,*args)
                    if not take(0x2ad9fdd,tag==ok):
                        events+='D'
                        if not take(0x2ada3da,flag==1):
                            events+='R'
                yield f'{mode} {flag} {height} {gates} {events} {1 if failed else 99} {result}'
    for i in range(256):
        computed=bytes((i+n)%256 for n in range(32))
        quorum=bytes((i-n)%256 for n in range(32))
        yield message(0x3b,computed,quorum)
        yield message(0x3c,computed,quorum)


def assess(d):
    s,starts,previous=static()
    labels=lanes(s)
    formatter,constants=formats(s)
    roots=reference(d/'join11')
    require(roots==reference(d/'join12'),'reference repeat')
    rows=list(traces(s,roots,formatter))
    expected=''.join(r+'\n' for r in rows)
    mutations={}
    for pc in (0x2ad9e74,0x4d991df,0x56468fd,0x56469f3,0x5646a09,0x5646bb7,
               0x5646cad,0x2ad9fdd,0x2ada3da):
        changes=sum(x!=y for x,y in zip(rows,traces(s,roots,formatter,pc),strict=True))
        require(changes>0,'undetected branch')
        mutations[hex(pc)]=changes
    for n in (11,12):
        folder=d/f'join{n}'
        fresh=subprocess.check_output([folder/'probe'],text=True,timeout=180)
        require(fresh==(folder/'probe.txt').read_text()==expected,'join trace')
        fresh=subprocess.check_output([folder/'recheck'],text=True,timeout=120)
        require(fresh==(folder/'recheck.txt').read_text()==(PRIOR/'cases.txt').read_text(),'admission')
        print(folder,'312 worker schedules, 512 format cases, 880 admission cases agree')
    result=dict(target_sha256=SHA256,capstone=cs.__version__,
                fdes={hex(a):s.fdes[hex(a)] for a in sorted(starts)},
                bindings={hex(a):hex(b) for a,b in REF.items()},
                slots={hex(a):hex(b) for a,b in SLOTS.items()},imports={hex(a):b for a,b in IMPORTS.items()},
                layouts=previous['layouts'],labels=labels,formats=constants,roots=roots,branch_controls=mutations,
                instructions={hex(a):[s.code[a].bytes.hex(),s.code[a].mnemonic+' '+s.code[a].op_str]
                              for a in sorted(s.chosen)})
    print(SHA256,{k:len(result[k]) for k in ('fdes','instructions','bindings','slots','imports')})
    print(mutations)
    return result,expected


if __name__=='__main__':
    ap=argparse.ArgumentParser()
    ap.add_argument('folder',type=Path)
    ap.add_argument('--write',action='store_true')
    args=ap.parse_args()
    result,expected=assess(args.folder)
    for name,text in [('records.json',json.dumps(result,indent=2)+'\n'),('cases.txt',expected)]:
        if args.write:
            (HERE/name).write_text(text)
        require((HERE/name).read_text()==text,'drift '+name)
