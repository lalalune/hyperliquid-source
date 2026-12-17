"""Recheck the #115 sampler fixtures, call-site guards and corruption controls."""
import hashlib
import json
import struct
import sys
import capstone

from fixtures import HERE, NUMERIC, Steps, Walk, timing_table, grouping_table
from samplers import x, require, BEGIN, L1, HOSTS, LOOKUPS, DIFF, TIMER, WIDTH
from abci_step_timer_115 import direct_branches, SITES
from block_step_sampler_state_115 import FIXED

MD = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
MD.detail = True
OWNER = 0x54a9c70
SLOTS = {0x64e1010:0x1547530,0x64e0990:0x1629690,0x64e0008:0x154ce40,
         0x64e1020:0x1548bb0,0x64eaaf8:0x44e99a0,0x64ea680:0x41c9f80,
         0x64df480:0x6355830,0x64df4a0:0x635de30,0x64df6e8:0x141e3a0,
         0x649cca0:0x9172e7,0x649cc90:0x9172e5}
CALLS = {0x54a9c89:TIMER,0x5b298f5:TIMER,0x5b2992d:DIFF,0x5b29990:TIMER,
         0x5b299ba:LOOKUPS[0],0x5b299d2:HOSTS[0],0x5b2a155:TIMER,0x5b2a18e:DIFF,
         0x5b2a1f1:TIMER,0x5b2a21a:LOOKUPS[1],0x5b2a232:HOSTS[1],
         0x5b29b75:0x5140660,0x5b2a3d5:0x513c970,0x5b29cba:0x5b70cf0,
         0x5b29e02:0x5b70cf0,0x5b2a51a:0x5b926e0,0x5b2a662:0x5b926e0,
         0x4da5eb5:0x51ef6f0,0x4da812a:0x51f1d30}
RAW = {0x54a9c8e:'48898424c0030000899424c8030000',0x54ab43e:'4889442450',
       0x54ab450:'4889442448',0x54ae021:'48b80000000000000080488d4801',
       0x54ae034:'48894c2428',0x5b2994a:'f20f2a442418',0x5b2a1ab:'f20f2a442418',
       0x440e47:'c0012fc0012fc000',0x43b857:'c000'}


def read(im,pc,n):
    pos = im.offset(pc)
    return im.blob[pos:pos+n]


def fde(im,start):
    a,b = im.exact_fde(start)
    data = read(im,a,b-a)
    return dict(end=hex(b),size=len(data),file_offset=im.offset(a),sha256=hashlib.sha256(data).hexdigest())


def sites(im):
    begin = direct_branches(im.blob,BEGIN)
    l1 = direct_branches(im.blob,L1)
    require(len(begin)==18 and all(op=='e8' for _,op in begin),'numeric calls')
    require(l1==[(s['site'],'e8') for s in SITES],'L1 calls')
    a,b = im.exact_fde(OWNER)
    ops = list(MD.disasm(read(im,a,b-a),a))
    index = {ins.address:i for i,ins in enumerate(ops)}
    require(ops[-1].address+ops[-1].size==b,'caller decode')
    # The checkpoint at +0x3c0 and pointer spill at +0x50 are shared
    # across these call instructions. Alternate paths exist for keys 4 and 5.
    starts = []
    for key,(pc,_) in zip(NUMERIC,begin,strict=True):
        i = index[pc]
        cmp,branch,lea,first,second,call = ops[i-5:i+1]
        if key==19:
            cmp,branch,lea,first,call = ops[i-4:i+1]
            second = ops[i-6]
        require(call.mnemonic=='call' and call.operands[0].imm==BEGIN,'caller')
        require(cmp.mnemonic=='cmp' and branch.mnemonic=='je' and
                branch.operands[0].imm==(0x54acd46 if key==4 else pc+5),'guard')
        require(lea.bytes.hex()=='488d9424c0030000','shared checkpoint')
        args = {ins.bytes.hex() for ins in (first,second)}
        tag = (b'\xbe'+struct.pack('<I',key)).hex() if key else '31f6'
        require(args=={'488b7c2450',tag},'tag and stored state')
        guard = bytes(cmp.bytes).hex()
        require(guard in ('483983d8120000','483908','483907'),'state comparison')
        if guard=='483908':
            need = ['488b442450','488b4c2448' if key<6 else '488b4c2428']
            before = ops[index[cmp.address]-2:index[cmp.address]]
            if key==6:
                need = ['488b442450','48894c2428']
            require([ins.bytes.hex() for ins in before]==need,'pointer and sentinel')
        else:
            prev = ops[index[cmp.address]-1]
            require(prev.bytes.hex()==('4889442448' if key==0 else
                   '488b442448' if key==1 else '488b442428'),'sentinel')
        addr = ops[index[cmp.address]-2].address
        starts.append(dict(key=key,pc=hex(pc),start=hex(addr),raw=read(im,addr,pc+5-addr).hex()))
    named = []
    for row in SITES:
        pc = row['site']
        for addr,raw in [row['tag_insn'],row['checkpoint_lea']]:
            require(read(im,addr,len(raw)//2).hex()==raw,'L1 immediate')
        require(im.fde(pc)==row['fde'],'L1 owner')
        start = row['checkpoint_lea'][0]-7
        require(read(im,start,7).hex()=='4881c7a0120000','L1 state offset')
        named.append(dict(pc=hex(pc),key=row['tag'],raw=read(im,start,pc+5-start).hex()))
    return dict(begin_block=starts,l1=named)


def mutations(im):
    results = {}
    for pc,old,new,kind in [
            (0x5b2993f,0x75,0x74,0),(0x5b2a1a0,0x75,0x74,1),
            (0x5b2996d,0x5e,0x59,0),(0x5b2a1ce,0x5e,0x59,1),
            (0x4da5e60,0x7b,0x7a,0),(0x4da7ef6,0x17,0x16,1),(0x4da7f72,0x5e,0x59,1)]:
        require(read(im,pc,1)[0]==old,'control byte')
        args = (kind,0,32,(1,3),(4,5),(4,6))
        a = Steps(im).sample(*args)
        b = Steps(im,{pc:new}).sample(*args)
        require(a!=b, f'timing control {pc:#x}')
        results[hex(pc)] = dict(before=old,after=new,inputs=args,original=a,changed=b)
    for kind,delta in ((0,0),(1,0x860)):
        for addr,old,new,n,sec in [
                (0x5b29bd9,3,4,3,359),(0x5b29ce2,1,2,2,360),
                (0x5b29d21,6,7,2,360),(0x5b29ba7,0,8,3,360)]:
            pc = addr+delta
            require(read(im,pc,1)[0]==old,'group control byte')
            args = kind,[(i,10+i,11+i) for i in range(n)],sec
            a = Walk(im).walk(*args)
            b = Walk(im,{pc:new}).walk(*args)
            require(a!=b, f'group control {pc:#x}')
            results[hex(pc)] = dict(before=old,after=new,inputs=args,original=a,changed=b)
    return results


def evidence(im):
    rel = im.relative()
    require(im.location(0x64bca88,rel)==('node/src/group_and_seq_sampler.rs',169,10),'Location')
    for pc,dst in SLOTS.items():
        require(rel[pc]==dst,'relocation')
    require(not {BEGIN,L1}.intersection(rel.values()),'new indirect lead')
    for pc,raw in {**FIXED,**RAW}.items():
        require(read(im,pc,len(raw)//2).hex()==raw,f'operand {pc:#x}')
    for pc,addr in CALLS.items():
        require(read(im,pc,5)==b'\xe8'+struct.pack('<i',addr-pc-5),f'call {pc:#x}')
    for pc,target in [(0x54acd40,0x54acb5b),(0x54acde9,0x54acb92)]:
        op = next(MD.disasm(read(im,pc,6),pc))
        require(op.mnemonic=='jne' and op.operands[0].imm==target,'alternate guard')
    times,walk = Steps(im),Walk(im)
    rows = timing_table(times,'--write' in sys.argv)
    groups = grouping_table(walk,'--write' in sys.argv)
    seen = times.seen|walk.seen
    funcs = {im.fde(pc)[0] for pc in seen | set(CALLS) | set(FIXED)}
    funcs.update({0x44e99a0,0x46dd620,0x41c9f80,0x1547530,0x154ce40,0x54864a0,0x5a06600,
                  0x51ef6f0,0x51f1d30,0x5c842e0})
    records = {hex(a):fde(im,a) for a in sorted(funcs)}
    for key,entry in records.items():
        entry['visited'] = sum(int(key,16)<=pc<int(entry['end'],16) for pc in seen)
    return dict(target_sha256=x.SHA256, timings=rows,groups=groups,calls=sites(im),
                relative={hex(pc):hex(dst) for pc,dst in SLOTS.items()},
                direct={hex(pc):hex(dst) for pc,dst in CALLS.items()},
                bytes={hex(pc):data for pc,data in sorted({**FIXED,**RAW}.items())},
                labels=[times.label(i).decode() for i in range(6)],
                threshold_table=read(im,0x917580,23*8).hex(),scale_table=read(im,0x4671d0,79*8).hex(),
                fdes=records,visited=len(seen),steps=times.steps+walk.steps,controls=mutations(im))


if __name__=='__main__':
    result = evidence(x.load_image())
    data = json.dumps(result,indent=2)+'\n'
    path = HERE/'records.json'
    if sys.argv[1:]==['--write']:
        path.write_text(data)
    require(path.read_text()==data,'sampler evidence')
    print(x.SHA256,result['timings'],result['groups'])
    print('direct calls',len(result['calls']['begin_block']),len(result['calls']['l1']),
          'visited',result['visited'],'steps',result['steps'],'controls',len(result['controls']))
