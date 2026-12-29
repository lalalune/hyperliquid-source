#!/usr/bin/env python3
"""Offline static #115 proof and independently authored Rust wire-model checks.
Run from repo root. Never loads or executes the captured ELF as code.
"""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import capstone
from capstone.x86 import X86_REG_RIP

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections
from fde_extents import eh_frame_records
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
REQUIRED = ['clearinghouseState','leadingVaults','totalVaultEquity','openOrders','agentAddress','agentValidUntil','cumLedger','meta','assetCtxs','serverTime','isVault','user','twapStates']
OPTIONAL = ['spotState','spotAssetCtxs','optOutOfSpotDusting','perpsAtOpenInterestCap']
MAPS = ['tokenToPortfolioBorrowRatio','tokenToPortfolioSupplyRatio','tokenToAvailableAfterMaintenance']
WRAPPERS = [0x2f15d40,0x2f15d80,0x2f15dc0,0x2f15e00,0x2f15f80,0x2f15fc0,0x2f16000,0x2f16040]
# Complete instruction assertions, checked from FDE-aligned decoding, not mid-instruction windows.
CHECKS = {
 0x2f15dd4: ('jmp','0x2ec6df0'), 0x2ec6eaa: ('jmp','0x2eb07a0'),
 0x2eb07d2: ('mov','byte ptr [rax + rsi], 0x5b'),
 0x2eb08d0: ('lea','rcx, [rcx + rcx*2]'),
 0x2eb08d4: ('mov','r14, qword ptr [rax + rcx*8 + 0x10]'),
 0x2eb08d9: ('mov','rdx, qword ptr [rax + rcx*8 + 0x18]'),
 0x2eb08f4: ('mov','byte ptr [rax + rsi], 0x22'),
 0x2eb0905: ('call','0x2ecabd0'),
 0x2eb091b: ('mov','byte ptr [rax + rsi], 0x22'),
 0x2f13191: ('mov','r13, qword ptr [rdi + 0x30]'),
 0x2f13195: ('mov','r12, qword ptr [rdi + 0x1c0]'),
 0x2f1319c: ('mov','r15, qword ptr [rdi + 0x210]'),
 0x2f13296: ('mov','rsi, rbx'),
 0x2f133a7: ('test','r13, r13'), 0x2f133aa: ('jne','0x2f133b3'),
 0x2f133ac: ('cmp','qword ptr [rbx + 0x48], 0'), 0x2f133b1: ('je','0x2f133c8'),
 0x2f133b3: ('lea','rsi, [rbx + 0x10]'), 0x2f133ba: ('call','0x2f16000'),
 0x2f133c8: ('test','r12, r12'), 0x2f133cb: ('je','0x2f133e5'),
 0x2f133e5: ('lea','rcx, [rbx + 0x242]'), 0x2f133ec: ('cmp','byte ptr [rcx], 0'), 0x2f133ef: ('je','0x2f13410'),
 0x2f13410: ('test','r15, r15'), 0x2f13413: ('je','0x2f1342c'), 0x2f13415: ('add','rbx, 0x200'),
 0x2f16014: ('jmp','0x2ebd2c0'), 0x2ebd37a: ('jmp','0x2f0eb30'),
 0x2f0eb41: ('lea','rcx, [rdi + 0xa0]'), 0x2f0eb48: ('mov','rbp, qword ptr [rdi]'),
 0x2f0eb4b: ('mov','r15, qword ptr [rdi + 0x38]'),
 0x2f0eb4f: ('mov','r13, qword ptr [rdi + 0x40]'),
 0x2f0eb53: ('mov','r12, qword ptr [rdi + 0x60]'),
 0x2f0eb57: ('mov','rax, qword ptr [rdi + 0x80]'),
 0x2f0eb8d: ('cmp','byte ptr [rcx], 0'), 0x2f0eb90: ('je','0x2f0ebb5'),
 0x2f0ebe1: ('test','r15, r15'), 0x2f0ebe4: ('je','0x2f0ec0d'),
 0x2f0ec0d: ('test','rbp, rbp'), 0x2f0ec10: ('je','0x2f0ec38'),
 0x2f0ec38: ('movabs','r14, 0x8000000000000001'),
 0x2f0ec42: ('cmp','r13, r14'), 0x2f0ec45: ('je','0x2f0ec72'),
 0x2f0ec72: ('cmp','r12, r14'), 0x2f0ec75: ('je','0x2f0eca2'),
 0x2f0eca2: ('cmp','qword ptr [rsp + 0x18], r14'), 0x2f0eca7: ('je','0x2f0ecd3'),
 0x2ec23ec: ('call','0x2f0e770'), 0x2ec2436: ('call','0x2f0e770'),
 0x2ebb8d9: ('mov','rsi, qword ptr [rbx]'), 0x2ebb8dc: ('call','0x2ee1ee0'),
 0x2f0e7d0: ('lea','rcx, [rbx + 0x18]'), 0x2f0e7f6: ('add','rbx, 0x20'),
 0x2ebfdea: ('jmp','0x2edf980'), 0x2edf98c: ('movsd','xmm0, qword ptr [rdi]'),
 0x2edf9b5: ('mov','byte ptr [rax + rsi], 0x22'),
 0x2ec7471: ('call','0x2eac9e0'), 0x2eacf07: ('call','0x2ee1ee0'), 0x2eacf46: ('call','0x2edf980'),
 0x2eaca3e: ('mov','byte ptr [rax + rsi], 0x5b'),
}

def require(ok, message):
    if not ok: raise ValueError(message)

def static_measure():
    data = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    require(hashlib.sha256(data).hexdigest() == SHA, 'target digest mismatch')
    sec = sections(data)
    _, fdes = eh_frame_records(data, sec)
    ends = {r['start']:r['end'] for r in fdes}
    def span(va, n):
        segment, = [s for s in sec if s['type'] != 8 and s['address'] <= va and va+n <= s['address']+s['size']]
        pos = segment['offset'] + va-segment['address']
        return data[pos:pos+n]
    dis = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64); dis.detail = True
    wanted = set(WRAPPERS + [0x2f13180,0x2f0eb30,0x2f0e770])
    wanted.update(start for start,end in ends.items() if any(start <= pc < end for pc in CHECKS))
    decoded = {}; rows_by_start = {}; extents = {}; raw = []
    for start in sorted(wanted):
        end = ends[start]; body = span(start, end-start)
        rows = list(dis.disasm(body,start)); rows_by_start[start] = rows
        require(sum(x.size for x in rows)==len(body), f'incomplete FDE {start:x}')
        extents[hex(start)] = {'end':hex(end),'bytes':len(body),'sha256':hashlib.sha256(body).hexdigest()}
        decoded.update({r.address:r for r in rows})
        # Concise raw evidence: all three record bodies, wrappers, selected helper instructions.
        for r in rows:
            if start in WRAPPERS + [0x2f13180,0x2f0eb30,0x2f0e770] or r.address in CHECKS:
                raw.append(f'{r.address:#x} {r.bytes.hex():<30} {r.mnemonic} {r.op_str}'.rstrip())
    anchors = {}
    for pc, expected in CHECKS.items():
        r = decoded[pc]; require((r.mnemonic,r.op_str)==expected, f'instruction {pc:x}: {r.mnemonic} {r.op_str}'.rstrip())
        anchors[hex(pc)] = {'bytes':r.bytes.hex(),'instruction':r.mnemonic+' '+r.op_str}
    def direct_fields(start):
        rows = rows_by_start[start]; fields=[]
        for i,r in enumerate(rows):
            if r.mnemonic!='lea' or not r.op_str.startswith('rsi, [rip'): continue
            require(r.operands[1].mem.base==X86_REG_RIP,'literal base')
            literal=r.address+r.size+r.operands[1].mem.disp
            after=rows[i+1:i+8]
            width=next(x.operands[1].imm for x in after if x.mnemonic=='mov' and x.op_str.startswith('edx, '))
            key=span(literal,width).decode('ascii')
            if key=='}': continue
            edge=next(x for x in after if x.mnemonic in ('call','jmp'))
            fields.append({'name':key,'literal':hex(literal),'length':width,'site':hex(r.address),'writer':hex(edge.operands[0].imm)})
        return fields
    parent=direct_fields(0x2f13180)
    for wrapper in WRAPPERS:
        field,=direct_fields(wrapper)
        calls=[r for r in rows_by_start[0x2f13180] if r.mnemonic=='call' and r.op_str==hex(wrapper)]
        require(len(calls)==1,'parent wrapper edge')
        field['wrapper']=hex(wrapper); field['parent_call']=hex(calls[0].address)
        field['order_site']=hex(calls[0].address)
        parent.append(field)
    parent.sort(key=lambda f:int(f.get('order_site',f['site']),16))
    require([x['name'] for x in parent]==REQUIRED+OPTIONAL,'webData2 keys/order')
    spot=direct_fields(0x2f0eb30); escrow=direct_fields(0x2f0e770)
    require([x['name'] for x in spot]==['portfolioMarginEnabled','balances','evmEscrows','portfolioMarginRatio']+MAPS,'spot keys/order')
    require([x['name'] for x in escrow]==['coin','token','total'],'escrow keys/order')
    offsets=[0xb8,0x128,0x1e8,0x140,0x22c,0,0x1f0,0x158,0x198,0x1f8,0x241,0x218,0x1c8,0x10,0x1b0,0x242,0x200]
    for f,off in zip(parent,offsets): f['value_offset']=hex(off)
    for f,off in zip(spot,[0xa0,0x10,0x28,0,0x40,0x60,0x80]): f['value_offset']=hex(off)
    for f,off in zip(escrow,[0,0x18,0x20]): f['value_offset']=hex(off)
    return {'target_sha256':SHA,'coordinates':'ELF virtual addresses','fields':{'webData2':parent,'spotState':spot,'escrow':escrow},'fdes':extents,'anchors':anchors}, '\n'.join(raw)+'\n'

def expected_lines():
    maximum=(1<<64)-1
    for maps in range(27):
        for inner in range(16):
            spot={}
            if inner&1: spot['portfolioMarginEnabled']=True
            spot['balances']=[{'synthetic':True}] if inner&4 else []
            if inner&8: spot['evmEscrows']=[{'coin':'quote"\\\n雪\x00','token':maximum,'total':'-0'},{'coin':'','token':0,'total':'0'}]
            if inner&2: spot['portfolioMarginRatio']='0'
            digits=maps
            for key in MAPS:
                if digits%3: spot[key]=[] if digits%3==1 else [[maximum,'1'],[0,'0']]
                digits//=3
            for outer in range(8):
                parent=dict(zip(REQUIRED,[[],[],'0',[],None,None,'0',[],[],maximum,False,'0x'+'0'*40,[]]))
                if inner&12: parent['spotState']=spot
                if outer&1: parent['spotAssetCtxs']=[{}]
                if outer&2: parent['optOutOfSpotDusting']=True
                if outer&4: parent['perpsAtOpenInterestCap']=['BTC','quote"\\雪']
                yield json.dumps([parent,spot],ensure_ascii=False,separators=(',',':')).encode()

def run():
    measurements, raw = static_measure()
    if '--record' in sys.argv:
        (HERE/'measurements.json').write_text(json.dumps(measurements,indent=2)+'\n', encoding="utf-8")
        (HERE/'static.txt').write_text(raw, encoding="utf-8")
    else:
        require(measurements==json.loads((HERE/'measurements.json').read_text(encoding="utf-8")),'static measurements drift')
        require(raw==(HERE/'static.txt').read_text(encoding="utf-8"),'raw disassembly drift')
    # Re-decode a deliberately changed condition and pass it to the same instruction check.
    decoder=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    changed=bytearray.fromhex(measurements['anchors']['0x2f133b1']['bytes']); changed[0]=0x75
    changed_row=next(decoder.disasm(bytes(changed),0x2f133b1))
    try:
        require((changed_row.mnemonic,changed_row.op_str)==CHECKS[0x2f133b1],'mutated branch')
    except ValueError: pass
    else: raise ValueError('branch mutation escaped instruction validation')
    require(subprocess.check_output(['rustc','--version'],text=True).startswith('rustc 1.95.0 '),'pinned rustc')
    env=dict(os.environ, CARGO_BUILD_JOBS='2')
    work=ROOT/'work/w23'; work.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='replay-',dir=work) as tmp:
        binary=str(Path(tmp)/'model'); tests=str(Path(tmp)/'tests')
        for output,extra in [(binary,[]),(tests,['--test'])]:
            subprocess.run(['rustc','--edition=2021','-Dwarnings',str(HERE/'model.rs'),'-o',output]+extra,check=True,env=env)
        subprocess.run([tests],check=True)
        output=subprocess.check_output([binary]); actual=output.splitlines(); expected=list(expected_lines())
        require(len(actual)==len(expected)==3456,'fixture count')
        for i,(got,want) in enumerate(zip(actual,expected)): require(got==want,f'wire mismatch case {i}')
        # Comparator negative controls: ensure representative wrong layouts fail byte equality.
        mutations=[expected[0].replace(b'"agentAddress":null,',b''),expected[0].replace(b'"balances":[]',b'"balances":null'),expected[-1].replace(b'"portfolioMarginRatio":"0"',b'"portfolioMarginRatio":0')]
        require(mutations[0]!=expected[0] and mutations[1]!=expected[0] and mutations[2]!=expected[-1],'wire mutation controls')
        result={'target_sha256':SHA,'fixtures':len(actual),'wire_bytes':len(output),'wire_sha256':hashlib.sha256(output).hexdigest(),'static_fdes':len(measurements['fdes']),'instruction_anchors':len(CHECKS),'parent_fields':17,'spot_fields':7,'escrow_fields':3,'rust_tests':1,'wire_mutation_controls':3,'static_instruction_mutation_controls':1,'captured_binary_executed':False,'comparison':'authored Rust vs independent Python expectations grounded in static instructions; not target differential execution'}
    if '--record' in sys.argv: (HERE/'results.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
    else: require(result==json.loads((HERE/'results.json').read_text(encoding="utf-8")),'results drift')
    print(json.dumps(result,indent=2))
if __name__=='__main__': run()
