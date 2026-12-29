"""Static producer/consumer check for the allocation hook's style switch."""
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from runpy import run_path
from struct import pack

prior = Path(__file__).resolve().parent.parent/'oom-hook'
with redirect_stdout(StringIO()) as log:
    h = run_path(str(prior/'compare.py'))
require, code, node, digest, ctx, rel, check, fde, md, bss, sections = (
    h[k] for k in 'require code node digest ctx rel check fde md bss sections'.split())
require(log.getvalue()==(prior/'offline.log').read_text(encoding="utf-8"))
print('RE-002 #11390 Linux x86-64 #115',digest(node),'oom-hook',digest(log.getvalue().encode()))
style, lookup, cache, lock = 0x5c9af30,0x5c81950,0x64fffc0,0x64ffff0
for i,a in [(3247,cache),(3321,lock)]:
    s = sections[i]
    require(s['sh_type']=='SHT_NOBITS' and bss['sh_addr']<=a<=bss['sh_addr']+bss['sh_size']-s['sh_size'])
    print('BSS',i,s.name,hex(a),s['sh_size'])
require(sections[3247]['sh_size']==1 and sections[3321]['sh_size']>=9)
require(rel(0x64ec928)==style and rel(0x64df4a0)==0x635de30)
raw, ops = h['place'](style,1321,[(2,cache),(4,lookup),(4,0x5c74b90),(9,0x64df4a0),(2,cache)])
# Two overlapping 8-byte stores followed by the terminator.
key = bytearray(15)
for pc in (0x5c9af5c,0x5c9af6d):
    x = ops[pc]
    k = ops[pc+x.size].operands[0].mem.disp+0x1b0
    key[k:k+8] = pack('<Q',x.operands[1].imm)
require(key==b'RUST_BACKTRACE\0' and ops[0x5c9af7e].operands[1].imm==0)
print('KEY immediate stores',key.hex())
for a,name in [(0x64ec6c8,'getenv'),(0x64df698,'strlen'),(0x64df508,'memcpy')]:
    require(a in ctx['slots'][name])
    print('IMPORT',hex(a),name)
for a,d in [(0x64df480,0x6355830),(0x64ec6d0,0x5c844a0),(0x64ec5b0,0x5c847a0),
            (0x64df498,0x141e264),(0x64df4c0,0x1680cab)]:
    require(rel(a)==d)
row, = [r for r in h['rows'] if r['start']==lookup]
require(row['end']==fde[lookup]['end'] and row['sysroot'] and row['crate']=='std')
require(sections[521].name.endswith(row['symbol'].split('.llvm.')[0]))
k = row['source_offset']
src = h['blob'][k:k+row['end']-lookup]
require(digest(src)==row['source_body_sha256'] and digest(code(lookup))==row['target_body_sha256'])
print('THIN',hex(lookup),hex(row['end']),row['cgu'],row['symbol'],k,digest(src))
pred = bytearray(src)
addresses = [lock,lock,lock,0x64ec6c8,0x64df698,0x64df480,0x64df508,lock,lock,
             0x64ec6d0,lock,0x64ec5b0,0x64df498,lock,0x63f0a50,lock,0x64ec5b0,0x64df4c0]
refs = [r for r in ctx['rel'][521].iter_relocations() if r['r_offset']!=94]
for r,a,ref in zip(row['relocations'],addresses,refs,strict=True):
    k,add = r['offset'],r['addend']
    sym = ctx['symbol'](ref)
    require((r['kind'],r['width'],add)==(ref['r_info_type'],4,ref['r_addend']))
    require(add==(4 if k==54 else -4) and pred[k:k+4]==bytes(4))
    require((a==lock)==(sym['st_shndx']==3321))
    pred[k:k+4] = pack('<i',a+add-lookup-k)
    print('EDGE',k,r['kind'],hex(a),add,sym.name or sections[sym['st_shndx']].name)
check('LOOKUP',src,pred,code(lookup))
env = {x.address:x for x in md.disasm(pred,lookup)}
require(sum(x.size for x in env.values())==len(src))
for x in env.values():
    print(hex(x.address),x.bytes.hex(),x.mnemonic,x.op_str or '-')
require(env[0x5c819b8].operands[0].imm==0x5c81a35 and env[0x5c81a35].operands[1].imm==1)
require(env[0x5c81a3a].op_str=='rsi, r14' and env[0x5c819a4].op_str=='r14, rax')
# Identify the LSDA protection around handle_error, including cleanup on unwind.
a = fde[lookup]['lsda']
start = 0x5c81a35-lookup
end = 0x5c81a43-lookup
landing = 0x5c81a45-lookup
uleb = lambda n: bytes([n]) if n<128 else bytes([128+n%128,n>>7])
fields = (0,start,0,0,start,end-start,landing,0,end,0x5c81a6a-lookup-end,0,0,
          0x5c81a6a-lookup,13,0x5c81a79-lookup,1)
sites = b''.join(map(uleb,fields))
require(node[a+3:a+5]==bytes([1,len(sites)]))
print('LSDA',hex(a),fields)
check('SITES',sites,sites,node[a+5:a+5+len(sites)])
# Compute style from instruction operands and trace both cache paths.
def imm(a):
    return ops[a].operands[-1].imm


require(ops[0x5c9af47].mnemonic=='dec' and ops[0x5c9af4c].mnemonic=='jb')
require(ops[0x5c9aff3].mnemonic=='lock cmpxchg' and ops[0x5c9b002].mnemonic=='jae')
require(ops[0x5c9b00e].mnemonic=='shr' and imm(0x5c9affc)==imm(0x5c9af4c)==0x5c9b010)
arms = [h['pc']+k for k in h['starts']]
for value in range(256):
    fast = (value-1)&255
    race = (imm(0x5c9b007)>>(value<<imm(0x5c9b004)))&255 if value<imm(0x5c9b000) else imm(0x5c9affe)
    require(race=={1:0,2:1,3:2}.get(value,3))
    require((fast<imm(0x5c9af49))==(value in (1,2,3)))
    if fast<3:
        require(fast==race)
    if value in (0,1,2,3,4,255):
        print('CACHE',value,'fast',fast if fast<3 else 'miss','observed',race,hex(arms[race]))
require(imm(0x5c9af52)%(1<<64)==env[0x5c819ce].operands[1].imm%(1<<64)==1<<63)
for value,expected in [(None,2),(b'',0),(b'0',2),(b'00',0),(b'1',0),(b'full',1),
                       (b'Full',0),(b'full ',0),(b'ful',0),(b'\xff',0)]:
    if value is None or (len(value)==imm(0x5c9afca) and value[0]==imm(0x5c9afd0)):
        store,result = imm(0x5c9afb2),imm(0x5c9afb5)
    elif len(value)==imm(0x5c9afc4) and value==pack('<I',imm(0x5c9afd7)):
        store,result = imm(0x5c9b020),imm(0x5c9b023)
    else:
        require(ops[0x5c9afe2].op_str=='ebx, ebx')
        store,result = imm(0x5c9afdf),0
    require(store==expected+1 and result==expected)
    print('SYNTHETIC',value,store,result,hex(arms[result]))
print('PASS 256 cache bytes, 10 synthetic byte strings or absence, failure and unwind edges')
require(pred[54:58]!=pack('<i',lock-4-lookup-54))
require(pred[239:243]!=pack('<i',0x64df490-4-lookup-239))
require(imm(0x5c9b007)!=0x03020100)
print('REJECT base lock byte, direct handle_alloc_error slot, identity style table')
