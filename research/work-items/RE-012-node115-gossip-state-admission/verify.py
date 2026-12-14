"""RE-012. Trace the state reply and compare the startup admission decisions."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys
import capstone as cs

HERE=Path(__file__).resolve().parent
OLD=HERE.parent/'RE-012-node115-gossip-evm-checkpoint'
sys.path[:0]=[str(HERE.parents[2]/'tools'),str(HERE.parent/'RE-002-node115-std-census'),
             str(HERE.parent/'RE-012-node115-gossip-evm-pages'),str(OLD)]
from bole_rate115 import load_image, SHA256
from byte_progress import digest, require
from comparison import read, resolve_import
from paths import rebuild, EDGES
from lanes import request, reply

SLOTS={0x64e0ad0:0x1506e40,0x64e0af0:0x1507680,0x64e7370:0x56471b0}
REF={
    0x2e3c108:0x2cd7d90,0x2e3c14c:0x2cd7d90,0x2cd7dee:0x2cd7ac0,0x2cd7e37:0x2cd7ac0,
    0x2cd7e7a:0x2cd7ac0,0x2cd7ec0:0x2cd7ac0,
    0x2ad7cf2:0x459718,0x2ad7cfe:0x4593d0,0x2ad7ff7:0x2b67e50,0x2b68425:0x60556d,
    0x2b6846e:0x27013e0,0x2b68700:0x60558a,0x2b687a7:0x2b788e0,0x2b688b4:0x26fe940,
    0x26fea2f:0x2ceaf00,0x26feb56:0x2ceaf00,0x26fef03:0x2ceaf00,
    0x2ceaf1a:0x2cd79c0,0x2ceaf39:0x60c07c,0x2ceaf49:0x2cd7960,0x2ceaf56:0x232bd60,
    0x2ceaf7c:0x2cd7ac0,0x2ceaf98:0x2ce1dc0,0x2ceb081:0x2cd7ac0,0x2ceb09d:0x2cd7ac0,
    0x2ceb0b9:0x2cd7ac0,0x2ce1e0c:0x2cd79c0,0x2ce1e2a:0x2ce1f81,0x2ce1e33:0x2ce1f15,
    0x2ce1f2a:0x27392f0,0x2739307:0x2cd7ca0,0x273935b:0x232c5f0,0x27393a7:0x2dafd30,
    0x27393d7:0x2dd25f0,0x2ce2094:0x2ce23e6,0x2ce1fe6:0x2ce215a,0x2ce21cd:0x2e3c0f0,
    0x2ce21df:0x232cfe0,0x2ce225f:0x2e3c0f0,0x2ce2271:0x232cfe0,0x2ce22d3:0x2ce27ef,
    0x2ce2912:0x2941350,0x294135d:0x2cd7ca0,0x2ad8511:0x603fac,0x2ad8732:0x2ad88b4,
    0x2ad8762:0x2ad87c2,0x2ad876b:0x2ada190,0x2ad87fc:0x38d2920,
    0x2ad8842:0x64e0ad0,0x2ad8864:0x64e0af0,0x2ad884a:0x2ad88b1,0x2ad886c:0x2ad88b1,
    0x2ad8888:0x2ad8cdb,0x2ad889e:0x2ad88ef,0x2ad8bca:0x64e7370,0x2ad88c1:0x24ec670,0x2ad8a66:0x24f49f0,0x2ad8bdc:0x2ad8c12,
    0x564741d:0x5346790,0x5647226:0x38d2920,0x56472e4:0x64e0ad0,0x2ad8dc1:0x452aab0,
    0x452ac61:0x457cf60,0x452ad4f:0x457cf60,0x2ad8df6:0x2ad8ea8,0x2ad8ea3:0x2ada190,
    0x2ad8eb0:0x16929b0,0x16929e6:0x44d722,0x1692a0e:0x43dde9,0x2ad8ec7:0x2bacad0,
    0x2bacb58:0x23b0180,0x2ad8f28:0x2d46f90,0x2ad8fcb:0x25d3e50,0x564a731:0x9287d4,
}
for pc in (0x2ad7d9e,0x2ad7dfa,0x2ad7f3a,0x2ad802b,0x2ad84bc,0x2b6891e,
           0x2b68947,0x2b68c4c,0x2b68dd1,0x26fedd8):
    REF[pc]=0x64df508
SPANS="""
232d018-232d02f 232d118-232d12a 2e3c1fd-2e3c2bc 56473ab-564749a
2ad7c98-2ad7d9e 2ad7de5-2ad7dfa 2ad7f2a-2ad7f46 2ad7fc1-2ad7ff7 2ad8013-2ad8037
2ad8141-2ad8156 2ad8178-2ad8190 2ad81bc-2ad81cc 2ad83a1-2ad85fc 2ad8601-2ad88ef
2ad89cf-2ad8c12 2ad8cb4-2ad8df6 2ad8ea0-2ad8f28 2b67e61-2b67e67 2b67ee6-2b67f07
2b6841e-2b6846e 2b686e1-2b687a7 2b68885-2b688b9 2b68901-2b68975 2b68c27-2b68c4c
2b68dbc-2b68e12 26fe951-26fe9a7 26feb28-26feb8a 26fec57-26fec62 26fedb9-26fedd8
2ceaf17-2ceafcc 2ceb041-2ceb0f9 2ce1dfe-2ce1e3c 2ce1f15-2ce1f5e 2ce1fde-2ce1fe6
2ce2065-2ce2094 2ce215a-2ce216a 2ce21cd-2ce21f1 2ce225f-2ce228d 2ce22c7-2ce22d3
2ce23e6-2ce23f6 2ce2711-2ce2721 2ce2907-2ce2929 2ce29cc-2ce29d0 2739302-27393e0
56471c4-5647226 56472e4-5647332 564749a-5647506 564a71e-564a73f 2bacb53-2bacb58
"""
MASK=(1<<64)-1
TOP=1<<63


class Slice:
    def __init__(self,im):
        self.im=im
        self.code={}
        self.fdes={}
        self.chosen=set()
        md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
        md.detail=True
        starts={im.fde(pc)[0] for pc in REF}|set(SLOTS.values())|set(EDGES)
        starts.update(int(s,16) for s in '2cd7ca0 2941350 457cf60 38d2920 232cfe0 2e3c0f0'.split())
        for start in sorted(starts):
            _,end=im.exact_fde(start)
            raw=read(im,start,end-start)
            insns=list(md.disasm(raw,start))
            require(sum(i.size for i in insns)==len(raw),f'extent {start:x}')
            self.fdes[hex(start)]=dict(end=hex(end),offset=im.offset(start),sha256=digest(raw))
            self.code.update({op.address:op for op in insns})
            if start in (0x2cd7ca0,0x2941350):
                self.chosen.update(op.address for op in insns)
        for v in SPANS.split():
            self.span(*(int(a,16) for a in v.split('-')))

    def op(self,pc):
        self.chosen.add(pc)
        return self.code[pc]

    def span(self,lo,hi):
        out=[]
        pc=lo
        while pc<=hi:
            op=self.op(pc)
            out.append(op)
            pc+=op.size
        require(out[-1].address==hi,f'span {lo:x}..{hi:x}')
        return out

    def imm(self,pc):
        op=self.op(pc)
        require(op.operands[-1].type==cs.CS_OP_IMM,hex(pc))
        return op.operands[-1].imm

    def ref(self,pc):
        op=self.op(pc)
        return pc+op.size+op.disp if 'rip' in op.op_str else self.imm(pc)

    def table(self,base,index):
        return base+struct.unpack('<i',read(self.im,base+4*index,4))[0]

    def label(self,error):
        a=self.table(0x9287d4,error-self.imm(0x564a721))
        ptr,size=(0x564aa1c,0x564aa2f) if a==0x564aa04 else (a+11,a+18)
        self.span(a,size)
        return read(self.im,self.ref(ptr),self.imm(size)).decode('ascii')


def project(s):
    for a,d in REF.items():
        require(s.ref(a)==d,f'edge {a:x}')
    rel=s.im.relative()
    for a,d in SLOTS.items():
        require(rel[a]==d,hex(a))
    require(resolve_import(s.im,0x64df508,'.rela.dyn',6)=='memcpy','framing copy')
    request(s.span)
    layouts=[reply(s.span,i) for i in range(2)]
    for a,v in [(0x60556d,b'abci_stream send tcp greeting'),(0x60558a,b'abci_stream recv greeting')]:
        require(read(s.im,a,len(v))==v,hex(a))
    timeouts=[struct.unpack('<d',read(s.im,s.ref(a),8))[0] for a in (0x2ad7cfe,0x2ad7cf2)]
    require(timeouts==[5,60],'timeouts')
    limits=[s.imm(p) for p in (0x2b686f7,0x2b686f2)]
    require(limits==[1000,4000000000] and s.op(0x2b686fc).mnemonic=='cmovne'
            and s.op(0x2b686e1).disp==s.op(0x2b67eed).disp==s.op(0x2b6841e).disp
            and s.op(0x2b6874d).disp==s.op(0x2b68885).disp==0x220
            and s.op(0x2b68784).disp-s.op(0x2b68792).disp==32 and s.imm(0x26feb32)==1,'limits')
    return dict(timeouts=timeouts,limits=limits,layouts=layouts)


def decisions(s):
    require(s.imm(0x232d018)==s.imm(0x232d11c)==s.op(0x2e3c2bc).disp==72 and
            s.op(0x2e3c237).operands[1].size==1,"signature and recovery byte")
    require(s.imm(0x2ceaf2f)==5 and s.op(0x2ceaf33).mnemonic=='ja','outer range')
    require(s.imm(0x2ce1e30)==1 and s.imm(0x2ce1e39)==2 and
            s.op(0x2ce1e3c).mnemonic=='jne','inner range')
    wire=[0x2ceaf49,0x2ceb071,0x2ceb051,0x2ceb061,0x2ceb041,0x2ceb0e7]
    rows=[]
    for tag,pc in enumerate(wire):
        require(s.table(0x60c07c,tag)==pc,'variant')
        if tag==0:
            raw=0
        else:
            base=s.imm(pc)&MASK
            delta=s.imm(0x2ceb0cf) if tag==1 else (-1 if tag==5 else s.imm(pc+10))
            raw=base+delta
        index=((raw+s.imm(0x2ad84f4)+1)&MASK) if raw>>s.imm(0x2ad8504) else 0
        require(index==tag and s.op(0x2ad8501).mnemonic=='inc' and s.op(0x2ad8508).mnemonic=='and',
                'variant unpack')
        target=s.table(0x603fac,index)
        reason=None
        if tag==0:
            require(target==0x2ad8521 and s.imm(0x2ad872e)==1 and
                    s.op(0x2ad8732).mnemonic=='jne','state')
        else:
            if tag==3:
                require(target==0x2ad889b and s.op(target).op_str=='r12b, r12b'
                        and s.op(0x2ad889e).mnemonic=='je','live')
                target=0x2ad889e+s.op(0x2ad889e).size
            reason=s.label(s.imm(target))
        rows.append(dict(wire=tag,decoded=hex(raw),handler=hex(s.table(0x603fac,index)),error=reason))
    require(s.op(0x2ad875b).mnemonic=='cmova' and s.op(0x2ad8750).mnemonic=='dec'
            and s.imm(0x2ad8767)==1 and s.op(0x2ad876b).mnemonic=='jne','hash unpack')
    inner=[]
    for raw in [(s.imm(0x2ce291f)+s.imm(0x2ce29cc))&MASK,0,TOP,(s.imm(0x2ce2711)-1)&MASK]:
        index=raw-TOP-1 if raw>(s.imm(0x2ad8742)&MASK) else s.imm(0x2ad8756)
        inner.append(index)
    require(inner==[0,1,1,2] and s.op(0x2ce271b).mnemonic=='dec','hash cases')
    require([s.op(a).disp for a in (0x2ad8801,0x2ad8808,0x2ad884c,0x2ad8853)]==
            [0x478,0x480,0x490,0x498] and s.op(0x2ad8764).op_str=='r13, r14'
            and s.op(0x2ad8bc7).op_str=='rdx, r13','quorum arguments')
    require(s.imm(0x564749a)==s.imm(0x2ad8bd8)==0x44 and
            s.imm(0x5647332)==s.imm(0x5647506)==s.imm(0x2ad88b1),'quorum arms')
    require(s.imm(0x2ad8dbc)==1 and s.imm(0x2bacb53)==2 and
            [s.op(a).disp for a in (0x2ad8d91,0x2ad8d99,0x2ad8da1,0x2ad8da9,0x2ad8db1)]==
            [0x100,0x360,0x220,0x368,0x350],'digest record')
    require([s.op(a).mnemonic for a in (0x2ad8ddc,0x2ad8de5,0x2ad8de9,0x2ad8ded)]==
            ['pcmpeqb','pcmpeqb','pand','pmovmskb'] and s.imm(0x2ad8df1)==65535,'compare')
    for a,b in [(0x44d722,b'\xc0\x11/hyperliquid_data\0'),(0x43dde9,b'\xc0\x10/evm_db_hub_slow\0')]:
        require(read(s.im,a,len(b))==b,'home')
    return dict(outer=rows,inner=inner,invalid=s.label(s.imm(0x2ad872b)),
                no_quorum=s.label(s.imm(0x2ad88b1)),mismatch=s.label(s.imm(0x2ad8ea0)))


def cases():
    for kind in range(1,7):
        yield kind,0,0,0,0,0,0
    for variant in [2,3]:
        yield 0,variant,0,0,0,0,0
    for variant in [0,1]:
        for flip in range(97):
            for gates in range(4):
                yield 0,variant,32,37,gates,flip,0
        for size in (0,1,63,64,65,250,251,1000,1001,1023,1024,1025,2048,4097,8192):
            for height in (0,1,MASK):
                yield 0,variant,size,height,3,0,0
        for bad in [1,2,3]:
            yield 0,variant,0,0,3,0,bad


def trace(s,dispatch,invert=0):
    def taken(pc,equal):
        op=s.op(pc)
        require(op.mnemonic in ('je','jne'),'conditional')
        return (equal==(op.mnemonic=='je')) ^ (invert==pc)
    out=[]
    for row in cases():
        kind,variant,size,height,gates,flip,bad=row
        log=''
        if bad in (1,2) or kind>s.imm(0x2ceaf2f) or variant>s.imm(0x2ce1e39):
            outcome='decode'
        elif kind:
            outcome=dispatch['outer'][kind]['error']
        elif variant==2:
            outcome=dispatch['invalid']
        else:
            if variant==0:
                log='L'
                fail=taken(0x2ad884a,not gates&1)
                if not fail:
                    log+='R'
                    fail=taken(0x2ad886c,not gates&2)
            else:
                log='M'
                fail=taken(0x2ad8bdc,bool(gates&1))
            if fail:
                outcome=dispatch['no_quorum']
            else:
                # The separate Rust oracle constructs the equality inputs.
                # A single flip changes the supplied hash or its preimage.
                mask=65535
                if 1<=flip<=32:
                    mask ^= 1<<((flip-1)%16)
                elif flip:
                    mask=0
                outcome='accepted' if taken(0x2ad8df6,mask==s.imm(0x2ad8df1)) else dispatch['mismatch']
        ok=outcome=='accepted'
        out.append(' '.join(map(str,(*row,(kind+variant+gates)&1,log+(':DOCFM' if ok else ':'),
                                     outcome,99 if ok else 1))))
    return out


def controls(s,dispatch,expected):
    results={}
    for pc in [0x2ad884a,0x2ad886c,0x2ad8bdc,0x2ad8df6]:
        n=sum(x!=y for x,y in zip(trace(s,dispatch,pc),expected))
        require(n>0,'undetected polarity')
        results[hex(pc)]=n
    # Change one memory displacement on a private copy of each operand.
    md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
    md.detail=True
    checks={}
    for kind,pc in [(0,0x2ce2170),(0,0x2ce21ad),(0,0x2ce2970),(0,0x2ad8cfe),(1,0x56471fe),(1,0x2739337),(1,0x2ce2417),
                    (1,0x2ce2498),(0,0x2ceb26c),(0,0x26fed67),(1,0x2ad86ab),(1,0x2ad8d41),
                    (0,0x2ad8d48)]:
        op=s.op(pc)
        raw=bytearray(op.bytes)
        require(op.disp_size>0,hex(pc))
        raw[op.disp_offset]^=1
        s.code[pc],=md.disasm(raw,pc)
        try:
            reply(s.span,kind)
        except ValueError:
            checks[hex(pc)]=raw.hex()
        else:
            raise AssertionError(f'unobserved operand {pc:#x}')
        finally:
            s.code[pc]=op
    return dict(branch_inversions=results,mutated_displacements=checks)


def verify(d):
    s=Slice(load_image())
    layout=project(s)
    dispatch=decisions(s)
    lines=trace(s,dispatch)
    mutations=controls(s,dispatch,lines)
    expected=''.join(line+'\n' for line in lines)
    for n in (9,10):
        folder=d/f'state{n}'
        fresh=subprocess.check_output([folder/'probe'],text=True,timeout=120)
        require(fresh==(folder/'observed.txt').read_text()==expected,'state traces')
        print(folder,len(lines),'traces agree')
    # Report new object and symbol identities while retaining the earlier run.
    dirs=[d/f'checkpoint{n}' for n in (9,10)]
    paths,source=rebuild(s.im,dirs,s.code)
    require(source.hex()==(OLD/'rebuilt.hex').read_text().strip(),'checkpoint bytes')
    for folder in dirs:
        fresh=subprocess.check_output([folder/'replay'],text=True,timeout=90)
        require(fresh==(folder/'observed.txt').read_text()==(OLD/'cases.txt').read_text(),'checkpoint')
    prior=json.loads((OLD/'records.json').read_text())
    for new,old in zip(paths['records'],prior['records'],strict=True):
        require(new['comparison']==old['comparison'] and new['target_body_sha256']==old['target_body_sha256']
                and new['relocations']==old['relocations'],'retained comparisons')
    results=dict(target_sha256=SHA256,capstone=cs.__version__,fdes=s.fdes,
                 layout=layout,dispatch=dispatch,controls=mutations,
                 bindings={hex(a):hex(b) for a,b in REF.items()},slots={hex(a):hex(b) for a,b in SLOTS.items()},
                 retained_checkpoint=paths,cases=len(lines),instructions={
                     hex(pc):[s.code[pc].bytes.hex(),s.code[pc].mnemonic+' '+s.code[pc].op_str]
                     for pc in sorted(s.chosen)})
    return results,expected


if __name__=='__main__':
    ap=argparse.ArgumentParser()
    ap.add_argument('folder',type=Path)
    ap.add_argument('--write',action='store_true')
    args=ap.parse_args()
    results,expected=verify(args.folder)
    for name,content in [('records.json',json.dumps(results,indent=2)+'\n'),('cases.txt',expected)]:
        if args.write:
            (HERE/name).write_text(content)
        require((HERE/name).read_text()==content,'drift '+name)
    print(SHA256,{k:len(results[k]) for k in ('fdes','instructions','bindings','slots')})
    print(results['controls'])
    print('retained checkpoint bytes and 384 cases on each build')
