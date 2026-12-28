#!/usr/bin/env python3
"""MIT. Static dispatch / exception-edge ownership checks. No target execution."""
import argparse, copy, importlib.util, json, struct, sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
PRIOR=HERE.parent/'RE-012-i3927-node-runtime-ownership-bind-unwind/replay.py'
spec=importlib.util.spec_from_file_location('bind_evidence',PRIOR)
p=importlib.util.module_from_spec(spec);spec.loader.exec_module(p)
FIELDS=[0x195,0x188,0xca,0x158,0x150]
COUNTS=[4,4,5,4,4]
BASES=[[0x603058,0x603068,0x603078,0x60308c,0x60309c],
       [0x607308,0x607318,0x607328,0x60733c,0x60734c]]
LANDINGS=[[0,0x2a645d1,0x2a645a0,0x2a6459b,0x2a6456c],
          [0,0x2b90a3a,0x2b90a06,0x2b90a01,0x2b909d2]]
LOCS=[['node/src/node_port.rs',32,63],['net_utils/src/async_sleep_retry.rs',30,44],
      ['net_utils/src/async_sleep_retry.rs',41,62],['net_utils/src/tcp/tcp_listener.rs',11,57],
      ['/home/ubuntu/hl/code_Mainnet/z_vendor/tokio/src/net/tcp/listener.rs',102,81]]

def check(ok,label):
    if not ok: raise ValueError(label)

def fact(i): return [hex(i.address),i.bytes.hex(),i.mnemonic+' '+i.op_str]

def collect(im):
    out={'target_sha256':p.PIN,'coordinate':'ELF linked VA; exclusive ends','polls':[],'helpers':[]}
    for helper,expected in [(0x1681e60,b'resumed after completion'),(0x1681e80,b'resumed after panicking')]:
        f=im.fdes[helper];ins=im.instructions(helper,f['end'])
        check(f['end']==helper+25 and f['lsda'] is None,'diagnostic FDE')
        check(ins[2].op_str=='rdx, rdi','Location forwarded as third argument')
        lea=ins[3];va=lea.address+lea.size+lea.operands[1].mem.disp
        text=im.read(va,ins[4].operands[1].imm)
        check(expected in text,'diagnostic literal')
        check(p.call_target(im,ins[5])=={'kind':'relative-slot','slot':'0x64df6b8','destination':'0x1680e80'},'diagnostic sink binding')
        out['helpers'].append({'start':hex(helper),'end':hex(f['end']),'fde':hex(f['fde']),
          'instructions':[fact(i) for i in ins],'literal_va':hex(va),'literal_hex':text.hex(),'literal':text.decode()})
    for unit,(start,end) in enumerate(p.POLLS):
        f=im.fdes[start];check(f['end']==end,'poll FDE')
        ins=im.instructions(start,end);code={i.address:i for i in ins}
        table_rows=p.lsda(im,f)['rows']
        jumps=[(n,i) for n,i in enumerate(ins) if i.mnemonic=='jmp' and i.op_str=='rax']
        check(len(jumps)==5 and sum(i.group(p.cs.CS_GRP_JUMP) and i.operands[0].type!=p.X86_OP_IMM for i in ins)==5,'complete indirect jump census')
        rows=[]
        for level,(n,jump) in enumerate(jumps):
            before=ins[:n]
            lea=next(i for i in reversed(before) if i.mnemonic=='lea' and i.op_str.startswith('rcx, [rip'))
            load=next(i for i in reversed(before) if i.mnemonic=='movzx' and i.op_str.startswith('eax, byte ptr'))
            check(load.operands[1].mem.disp==FIELDS[level],'selector field')
            base=lea.address+lea.size+lea.operands[1].mem.disp
            check(base==BASES[unit][level],'table RIP binding')
            idx=ins.index(lea)
            check(ins[idx+1].mnemonic+' '+ins[idx+1].op_str=='movsxd rax, dword ptr [rcx + rax*4]' and
                  ins[idx+2].mnemonic+' '+ins[idx+2].op_str=='add rax, rcx','signed table-relative dispatch')
            raw=im.read(base,COUNTS[level]*4)
            dest=[base+x for x in struct.unpack('<'+'i'*COUNTS[level],raw)]
            check(all(x in code for x in dest),'table instruction boundaries')
            dispatch=[fact(i) for i in ins if load.address<=i.address<=jump.address]
            terminals=[]
            for state in (1,2):
                pc=dest[state];trace=[]
                while code[pc].mnemonic!='call':
                    i=code[pc];check(i.mnemonic in ('lea','mov'),'straight diagnostic entry')
                    trace.append(fact(i));pc+=i.size
                call=code[pc];trace.append(fact(call));binding=p.call_target(im,call)
                expected=0x1681e60 if state==1 else 0x1681e80
                check(binding.get('destination')==hex(expected),'terminal-state helper polarity')
                loc_ins=code[int(trace[-2][0],16)]
                check(loc_ins.mnemonic=='lea' and loc_ins.op_str.startswith('rdi, [rip'),'Location argument')
                loc=loc_ins.address+loc_ins.size+loc_ins.operands[1].mem.disp
                blob=im.read(loc,24);size,line,col=struct.unpack_from('<QII',blob,8)
                ptr=im.relocations[loc];path=im.read(ptr,size).decode()
                check([path,line,col]==LOCS[level],'source ownership')
                owner=[r for r in table_rows if r[0]<=pc<r[1]]
                check(len(owner)==1 and owner[0][2]==LANDINGS[unit][level] and owner[0][3]==0,'terminal cleanup landing')
                terminals.append({'state':state,'trace':trace,'call':binding,
                    'location':{'va':hex(loc),'raw':blob.hex(),'path_va':hex(ptr),'path':path,'line':line,'column':col},
                    'lsda_row':[hex(x) for x in owner[0]]})
            rows.append({'field':hex(FIELDS[level]),'table':hex(base),'raw':raw.hex(),
                'targets':[hex(x) for x in dest],'dispatch':dispatch,'terminals':terminals})
        # Verify the alias-producing instructions from complete FDE decoding.
        aliases_expected=[
          ('lea','rdx, [rbx + 0x188]'),('lea','rsi, [rbx + 0x50]'),
          ('mov','qword ptr [rsp + 0x18], rdx'),('mov','qword ptr [rsp + 0x58], rsi'),
          ('lea','r12, [rbx + 0x158]'),('lea','r13, [rbx + 0xd0]'),
          ('lea','r15, [rbx + 0x150]'),('mov','r15, rdx')]
        alias_facts=[]
        for mn,ops in aliases_expected:
            found=[i for i in ins if i.mnemonic==mn and i.op_str==ops]
            check(bool(found),'dispatch alias producer')
            alias_facts.extend(fact(i) for i in found)
        contexts={(level,state):context(code,rows,start,level,state) for level in range(1,5) for state in (1,2)}
        paths=[walk(im,code,unit,level,state,retained,contexts[level,state])
               for level in range(1,5) for state in (1,2) for retained in (0,1)]
        secondary=[]
        pcs={int(c['pc'],16) for case in paths for path in case['paths'] for c in path['calls']
             if c.get('destination')!='0x63f0a50'}
        for pc in sorted(pcs):
            row=next((r for r in table_rows if r[0]<=pc<r[1]),None)
            entry={'call_pc':hex(pc),'lsda_row':[hex(x) for x in row] if row else None}
            if row and row[2]:
                i=code[row[2]]
                check(row[3]==1 and i.mnemonic=='call','secondary cleanup action')
                binding=p.call_target(im,i)
                check(binding.get('destination')=='0x1680cab' and binding.get('slot')=='0x64df4c0','secondary cleanup binding')
                entry.update(landing=fact(i),binding=binding)
            secondary.append(entry)
        used={int(pc,16) for case in paths for path in case['paths'] for pc in path['pcs']}
        out['polls'].append({'start':hex(start),'end':hex(end),'fde':hex(f['fde']),
          'file_offset':hex(im.offset(start)),'body_sha256':p.sha(im.read(start,end-start)),
          'secondary_unwind':secondary,'alias_facts':alias_facts,'tables':rows,'landing_paths':paths,
          'landing_instructions':[fact(code[pc]) for pc in sorted(used)]})
    return out

def context(code,tables,start,level,state):
    # Follow actual straight dispatch prefixes, selecting ancestor state 3.
    # Derive pointer aliases/spills rather than assuming them from prose.
    aliases={'rsi':0};stack={};pcs=[]
    pc=start
    for depth in range(level+1):
        stop=int(tables[depth]['dispatch'][-1][0],16)
        while pc!=stop:
            check(pc in code,'dispatch prefix boundary')
            i=code[pc];pcs.append(pc)
            check(i.mnemonic in ('push','sub','mov','movzx','lea','movsxd','add'),
                  'straight ancestor dispatch prefix')
            if i.mnemonic=='mov':
                dst,src=i.operands
                if dst.type==p.cs.x86.X86_OP_REG:
                    value=aliases.get(i.reg_name(src.reg)) if src.type==p.cs.x86.X86_OP_REG else None
                    aliases.pop(i.reg_name(dst.reg),None)
                    if value is not None:aliases[i.reg_name(dst.reg)]=value
                elif dst.type==p.X86_OP_MEM:
                    check(i.reg_name(dst.mem.base)=='rsp','no future writes in resume prefix')
                    if src.type==p.cs.x86.X86_OP_REG and i.reg_name(src.reg) in aliases:
                        stack[dst.mem.disp]=aliases[i.reg_name(src.reg)]
            elif i.mnemonic=='lea':
                dst,src=i.operands;name=i.reg_name(dst.reg)
                base=aliases.get(i.reg_name(src.mem.base));aliases.pop(name,None)
                if base is not None:aliases[name]=base+src.mem.disp
            elif i.mnemonic in ('movzx','movsxd','add'):
                aliases.pop(i.reg_name(i.operands[0].reg),None)
            pc+=i.size
        pcs.append(stop)
        pc=int(tables[depth]['targets'][state if depth==level else 3],16)
    while code[pc].mnemonic!='call':
        i=code[pc];pcs.append(pc)
        if i.mnemonic=='mov':
            dst,src=i.operands
            check(dst.type==src.type==p.cs.x86.X86_OP_REG,'terminal alias copy')
            aliases[i.reg_name(dst.reg)]=aliases[i.reg_name(src.reg)]
        else:check(i.mnemonic=='lea' and i.op_str.startswith('rdi, [rip'),'terminal Location')
        pc+=i.size
    return aliases,stack,[hex(pc) for pc in pcs]

def walk(im,code,unit,level,state,retained,context):

    # Abstract local CFG propagation, not execution. Ancestor coroutine states
    # are 3 on the selected resume route. Other memory is unknown.
    aliases,stack,prefix=context
    aliases=aliases.copy()
    tags={FIELDS[k]:3 for k in range(level)};tags[FIELDS[level]]=state;tags[0xc9]=retained
    queue=[(LANDINGS[unit][level],aliases,tags,[],[],[],[],None)]
    completed=[]
    while queue:
        pc,aliases,tags,seen,calls,writes,guards,condition=queue.pop()
        while True:
            check(pc in code and pc not in seen,'bounded landing CFG')
            i=code[pc];seen=seen+[pc];nextpc=pc+i.size
            if i.mnemonic=='call':
                binding=p.call_target(im,i)
                if binding.get('destination') in ('0x2ac88f0','0x2cab610'):
                    helper=int(binding['destination'],16);body=im.instructions(helper,im.fdes[helper]['end'])
                    check(body[0].mnemonic+' '+body[0].op_str=='cmp byte ptr [rdi + 0x88], 3','operation first guard')
                    check(body[1].mnemonic=='jne' and body[1].operands[0].imm==body[-1].address and body[-1].mnemonic=='ret','operation bypass')
                    check(aliases.get('rdi')==0xd0 and tags.get(0x158) in (1,2),'operation helper is no-op on terminal path')
                    binding={**binding,'first_tag':tags[0x158],'bypass_facts':[fact(body[0]),fact(body[1]),fact(body[-1])]}
                calls=calls+[{'pc':hex(pc),**binding}]
                if binding.get('destination')=='0x63f0a50':
                    check(tags.get(0x195)==2,'outer poisoned before resume')
                    completed.append({'pcs':[hex(a) for a in seen],
                         'calls':calls,'writes':writes,'guards':guards});break
                check(binding.get('destination')!='0x1680cab','unexpected abort path')
                for r in ('rax','rcx','rdx','rsi','rdi'): aliases.pop(r,None)
            elif i.mnemonic=='jmp': nextpc=i.operands[0].imm
            elif i.mnemonic in ('je','jne','jle'):
                take=condition if i.mnemonic=='je' else (None if condition is None else not condition)
                if i.mnemonic=='jle': take=None
                target=i.operands[0].imm
                guards=guards+[[hex(pc),i.mnemonic,take]]
                if take is None:
                    queue.append((target,aliases.copy(),tags.copy(),seen,calls,writes,guards,None))
                elif take: nextpc=target
                condition=None
            elif i.mnemonic=='cmp':
                op=i.operands[0];rhs=i.operands[1];condition=None
                if op.type==p.X86_OP_MEM and rhs.type==p.X86_OP_IMM:
                    off=aliases.get(i.reg_name(op.mem.base))
                    if off is not None and off+op.mem.disp in tags:
                        condition=tags[off+op.mem.disp]==rhs.imm
            elif i.mnemonic=='test': condition=None
            elif i.mnemonic=='mov':
                dst,src=i.operands
                if dst.type==p.X86_OP_MEM and src.type==p.X86_OP_IMM:
                    off=aliases.get(i.reg_name(dst.mem.base))
                    check(off is not None,'known poison-write alias')
                    off+=dst.mem.disp
                    for k in range(dst.size): tags[off+k]=(src.imm>>(8*k))&255
                    writes=writes+[[hex(pc),hex(off),dst.size,src.imm]]
                elif dst.type==p.cs.x86.X86_OP_REG:
                    reg=i.reg_name(dst.reg);value=None
                    if src.type==p.X86_OP_MEM and i.reg_name(src.mem.base)=='rsp':
                        value=stack.get(src.mem.disp)
                    elif src.type==p.cs.x86.X86_OP_REG: value=aliases.get(i.reg_name(src.reg))
                    aliases.pop(reg,None)
                    if value is not None: aliases[reg]=value
            elif i.mnemonic=='lea':
                dst,src=i.operands;reg=i.reg_name(dst.reg);base=aliases.get(i.reg_name(src.mem.base))
                if base is not None: aliases[reg]=base+src.mem.disp
                else: aliases.pop(reg,None)
            elif i.mnemonic not in ('movabs','xor'): raise ValueError('unhandled landing instruction '+i.mnemonic+' '+i.op_str)
            pc=nextpc
    banned=[0x2ab0780,0x2c96c90]
    if level==1: banned += [0x2ab0370,0x2c96930]
    check(bool(completed),'landing reaches resume')
    for path in completed:
        check(not any(c.get('destination') in [hex(x) for x in banned] for c in path['calls']),
              'terminal discriminant excludes live-arm drop')
    return {'level':level,'state':state,'retained_flag':retained,'dispatch_prefix':prefix,'paths':completed}

def controls(im,result):
    original_read=im.read
    count=0
    def reject(action,label):
        nonlocal count
        try: action()
        except (ValueError,KeyError): count+=1
        else: raise ValueError('control accepted: '+label)
    # Redirect each terminal state to the other VALID entry. These controls
    # cannot be rejected merely by an instruction-boundary check.
    for poll in result['polls']:
        for table in poll['tables']:
            base=int(table['table'],16)
            for state in (1,2):
                changed=bytearray(bytes.fromhex(table['raw']))
                changed[state*4:state*4+4]=changed[(3-state)*4:(3-state)*4+4]
                def read(va,size,b=base,raw=bytes(changed)):
                    return raw if va==b and size==len(raw) else original_read(va,size)
                im.read=read;reject(lambda:collect(im),'terminal polarity')
                im.read=original_read
            loc=int(table['terminals'][0]['location']['va'],16)
            changed=bytearray(original_read(loc,24));changed[16]^=1
            im.read=lambda va,size,l=loc,raw=bytes(changed): raw if va==l and size==24 else original_read(va,size)
            reject(lambda:collect(im),'source line');im.read=original_read
    original_lsda=p.lsda
    for unit in range(2):
        for level in range(1,5):
            def lsda(image,f,u=unit,l=level):
                row=copy.deepcopy(original_lsda(image,f))
                if f['start']==p.POLLS[u][0]:
                    for r in row['rows']:
                        if r[2]==LANDINGS[u][l]:r[2]+=1
                return row
            p.lsda=lsda;reject(lambda:collect(im),'landing');p.lsda=original_lsda
    for slot in (0x64e1360,0x64e1368,0x64df6b8,0x64df4c0):
        old=im.relocations[slot];im.relocations[slot]=old+1
        reject(lambda:collect(im),'helper binding');im.relocations[slot]=old
    # Reachable outer poison stores: preserve instruction size and CFG.
    for pc in (0x2a64664,0x2b90ab8):
        start,end=next((a,b) for a,b in p.POLLS if a<=pc<b)
        body=bytearray(original_read(start,end-start));body[pc-start+6]=3
        im.read=lambda va,size,s=start,e=end,raw=bytes(body): raw if (va,size)==(s,e-s) else original_read(va,size)
        reject(lambda:collect(im),'poison value');im.read=original_read
    for unit in range(2):
        for level,base in enumerate(BASES[unit]):
            for cell in range(COUNTS[level]):
                changed=bytearray(original_read(base,COUNTS[level]*4))
                value=struct.unpack_from('<i',changed,cell*4)[0]
                struct.pack_into('<i',changed,cell*4,value+1)
                im.read=lambda va,size,b=base,raw=bytes(changed): raw if va==b and size==len(raw) else original_read(va,size)
                reject(lambda:collect(im),'interior table destination');im.read=original_read
    for pc,offset in ((0x2a6456f,3),(0x2a645d4,3),(0x2b909d5,3),(0x2b90a3d,3),
                      (0x2a642ce,4),(0x2b9073e,4)):
        start,end=next((a,b) for a,b in p.POLLS if a<=pc<b)
        body=bytearray(original_read(start,end-start))
        body[pc-start+offset]=1 if offset==3 else 0x19
        im.read=lambda va,size,s=start,e=end,raw=bytes(body): raw if (va,size)==(s,e-s) else original_read(va,size)
        reject(lambda:collect(im),'tag guard or alias spill');im.read=original_read
    for start,end in p.POLLS:
        im.fdes[start]['end']=end-1
        reject(lambda:collect(im),'short FDE')
        im.fdes[start]['end']=end
    check(count==94,'control denominator')
    return count

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--write',action='store_true');args=ap.parse_args()
    im=p.Image();result=collect(im);result['controls_rejected']=controls(im,result)
    result['tools']={'python':sys.version.split()[0],'capstone':p.cs.__version__}
    result['prior_reader_sha256']=p.sha(PRIOR.read_bytes())
    encoded=json.dumps(result,indent=2)+'\n'
    if args.write:(HERE/'records.json').write_text(encoded, encoding="utf-8")
    else:check(json.loads((HERE/'records.json').read_text(encoding="utf-8"))==result,'exact replay')
    print('PASS: 10 dispatch tables / 42 entries; 20 terminal helper, Location and LSDA bindings')
    print('PASS: 32 fixed-discriminant landing cases; unknown capacity branches split conservatively')
    print('PASS: no live-arm error drop; each retained landing path poisons outer state before resume')
    print('PASS: 2 complete diagnostic FDEs and literal/relocation ABI bindings; 94 corruption controls')
if __name__=='__main__':main()
