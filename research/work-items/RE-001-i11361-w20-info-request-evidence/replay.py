#!/usr/bin/env python3
"""MIT. Offline static request/response join for node #115. No target execution."""
import copy
import hashlib
import importlib.util
import json
import re
import struct
import subprocess
import sys
from pathlib import Path

import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_REG, X86_OP_MEM, X86_REG_RIP

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
sys.dont_write_bytecode = True

def module(path, name):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

def run(*args):
    return subprocess.check_output(args, cwd=ROOT, text=True).strip()

def insn_record(i):
    return {'va': hex(i.address), 'bytes': i.bytes.hex(), 'asm': i.mnemonic + ' ' + i.op_str}

def tag_paths(node, start):
    """Follow both branch successors, retaining only exact r13 immediate constants.
    Stop at the common response tag store. This is reachability, not path feasibility.
    Calls preserve r13 under SysV; every other r13 write invalidates the constant.
    """
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    lo, hi = 0x29738e0, 0x2977559
    instructions = {i.address: i for i in md.disasm(node.read(lo, hi-lo), lo)}
    todo, seen, found = [(start, None, None)], set(), {}
    while todo:
        pc, value, setter = todo.pop()
        key = (pc, value, setter)
        if key in seen or pc not in instructions:
            continue
        seen.add(key)
        i = instructions[pc]
        if pc == 0x2975c0c:
            if value is not None:
                found[(value, setter)] = {'tag': value, 'setter': insn_record(instructions[setter]), 'store': insn_record(i)}
            continue
        _, writes = i.regs_access()
        if any(i.reg_name(r) in ('r13', 'r13d', 'r13w', 'r13b') for r in writes):
            value, setter = None, None
            if i.mnemonic == 'mov' and i.operands[0].type == X86_OP_REG and i.reg_name(i.operands[0].reg) in ('r13', 'r13d') and i.operands[1].type == X86_OP_IMM:
                value, setter = i.operands[1].imm, pc
        if i.mnemonic in ('ret', 'ud2'):
            continue
        if i.mnemonic.startswith('j'):
            if i.operands[0].type == X86_OP_IMM:
                todo.append((i.operands[0].imm, value, setter))
            if i.mnemonic == 'jmp':
                continue
        todo.append((pc+i.size, value, setter))
    return sorted(found.values(), key=lambda x:(x['tag'], x['setter']['va']))


def field_literals(node, start):
    """Record local RIP string pointer + immediate length + following direct call.
    These are literal arguments, not automatically complete JSON field schemas.
    """
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
    rows=list(md.disasm(node.read(start,node.size(start)),start));out=[]
    for k,i in enumerate(rows):
        if i.mnemonic!='lea' or i.op_str.split(',')[0]!='rsi':continue
        m=i.operands[1]
        if m.type!=X86_OP_MEM or m.mem.base!=X86_REG_RIP:continue
        va=i.address+i.size+m.mem.disp;length=None;literal_load=None
        for j in rows[k+1:k+7]:
            if j.mnemonic=='mov' and j.op_str.startswith('edx, ') and j.operands[1].type==X86_OP_IMM:
                length=j.operands[1].imm;literal_load=j
            if j.mnemonic=='call':
                if length is not None and 1<length<=64 and j.operands[0].type==X86_OP_IMM:
                    try:text=node.read(va,length).decode('ascii')
                    except (UnicodeDecodeError,StopIteration):break
                    if re.fullmatch('[a-zA-Z][a-zA-Z0-9_]*',text):
                        out.append({'text':text,'literal_va':hex(va),'pointer':insn_record(i),'length':insn_record(literal_load),'call':insn_record(j)})
                break
            if j.mnemonic.startswith('j') or j.mnemonic=='ret':break
            if any(j.reg_name(r) in ('rsi','esi','si','sil') for r in j.regs_access()[1]):break
            if any(j.reg_name(r) in ('rdx','edx','dx','dl','dh') for r in j.regs_access()[1]) and j is not literal_load:break
    return out

def serializer(node, index):
    table = 0x642598
    entry = table + struct.unpack('<i',node.read(table+4*index,4))[0]
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    code = list(md.disasm(node.read(entry,180),entry))
    prefix=[]
    for i in code:
        prefix.append(insn_record(i))
        if i.mnemonic == 'call' and i.operands[0].type == X86_OP_IMM:
            wrapper=i.operands[0].imm
            break
        if i.mnemonic == 'jmp':
            raise AssertionError(('unexpected serializer pre-call jump',index))
    else:
        raise AssertionError(('no wrapper',index))
    if not (wrapper in node.fdes):
        raise AssertionError()
    calls=[]
    for i in md.disasm(node.read(wrapper,node.size(wrapper)),wrapper):
        if i.mnemonic=='call' and i.operands[0].type == X86_OP_IMM:
            target=i.operands[0].imm
            if 0x2ea0000 <= target < 0x2f30000 and target not in (0x2ef3770,0x2ee9e50,0x2f043f0,0x2f00c30):
                if not (target in node.fdes):
                    raise AssertionError()
                calls.append({'call':insn_record(i),'target':hex(target),'fde_end':hex(node.fdes[target]),'sha256':hashlib.sha256(node.read(target,node.size(target))).hexdigest()})
    return {'index':index,'table_slot':hex(table+4*index),'table_bytes':node.read(table+4*index,4).hex(),'entry':hex(entry),'payload_loads_and_wrapper_call':prefix,'wrapper':hex(wrapper),'wrapper_end':hex(node.fdes[wrapper]),'wrapper_sha256':hashlib.sha256(node.read(wrapper,node.size(wrapper))).hexdigest(),'inner_direct_calls':calls,'literal_arguments':[x for target in sorted(set(int(c['target'],16) for c in calls)-{0x2f02850}) for x in field_literals(node,target)],'wire_layout':'partial: serializer entry and payload loads proven; full JSON field/value layout not proven by this packet'}

INPUTS=[
 'research/work-items/RE-015-node115-info-api-query-map/map.py',
 'research/work-items/RE-015-node115-info-api-dispatcher-map/map.py',
 'research/work-items/RE-015-node115-info-api-dispatcher-map/dispatcher-map.json',
 'research/work-items/RE-015-node115-info-api-query-map/query-map.json',
 'src/info-api/src/request.rs','tools/elf_index.py','tools/fde_extents.py',
 'src/hl-node/src/http_server.rs',
]

def derive(reference):
    q=module(INPUTS[0],'query_map')
    dmod=module(INPUTS[1],'dispatcher_map')
    node=q.Node()
    inputs=dmod.extract(ROOT/'artifacts/node/115/hl-node')
    dispatch=dmod.analyse(inputs)
    if not (dispatch==json.loads((ROOT/INPUTS[2]).read_text())):
        raise AssertionError()
    query=q.derive(node,lambda _:None)
    prior=json.loads((ROOT/INPUTS[3]).read_text())
    def without_owner(x):
        if isinstance(x,dict):return {k:without_owner(v) for k,v in x.items() if k!='owner'}
        if isinstance(x,list):return [without_owner(v) for v in x]
        return x
    if not (without_owner(query)==without_owner(prior)):
        raise AssertionError()
    names=q.request_names()
    # Authenticate the 55 names against relocated pointer/length pairs in the ELF.
    for n,name in enumerate(names):
        slot=0x643a9e0+16*n
        ptr=node.slots.get(slot,struct.unpack('<Q',node.read(slot,8))[0])
        length=struct.unpack('<Q',node.read(slot+8,8))[0]
        if not (node.read(ptr,length).decode()==name):
            raise AssertionError()
    bindings=[]
    for path in INPUTS:
        data=subprocess.check_output(['git','show',f'{reference}:{path}'],cwd=ROOT)
        if path!='src/hl-node/src/http_server.rs':
            if not (data==(ROOT/path).read_bytes()):
                raise AssertionError(f'local dependency differs from reference: {path}')
        bindings.append({'path':path,'sha256':hashlib.sha256(data).hexdigest()})
    http=subprocess.check_output(['git','show',f'{reference}:src/hl-node/src/http_server.rs'],cwd=ROOT).decode()
    body=http.split('fn handle_info_request(',1)[1].split('\nfn handle_evm_rpc',1)[0]
    pairs=re.findall(r'Self::(\w+) => "(\w+)",',(ROOT/INPUTS[4]).read_text().split('as_wire_name')[1].split('discriminant')[0])
    rust=dict((wire,variant) for variant,wire in pairs)
    mentioned=set(re.findall(r'InfoRequest::(\w+)',body))
    if not ('eng.delegator_summary(user).write_json' in body):
        raise AssertionError()
    placeholders=set()
    if not (not any('InfoRequest::'+name in body for name in ('WebData2','Delegations','FileSnapshot'))):
        raise AssertionError()
    rows=[]
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    for arm,chain in zip(dispatch['arms'],query['arms']):
        n=arm['arm'];name=names[n]
        start=int(dispatch['drop_states'][arm['states'][0]]['resume'],16) if arm['states'] else int(arm['entry'],16)
        paths=tag_paths(node,start)
        ordinary=[p for p in paths if 2<=p['tag']<=56]
        if name=='userFees':
            if not (not ordinary):
                raise AssertionError()
            index=21
            special='niche: poll output first word forwarded; serializer maps input tags below 2 to index 21; payload-domain validity remains unproven'
        else:
            if not (len(ordinary)==1):
                raise AssertionError((name,ordinary))
            index=ordinary[0]['tag']-2
            special=None
        layout=serializer(node,index)
        layout['join_status']='conditional niche candidate' if special else 'constant tag proven to common output store'
        readers=[]
        state_windows=[]
        closures=[]
        for inner in chain.get('inner',[]):
            for wrapper in inner['wrappers']:
                for closure in wrapper['closures']:
                    closures.append(closure['fde'])
                    cv=int(closure['fde'],16)
                    ci=list(md.disasm(node.read(cv,node.size(cv)),cv))
                    for k,ins in enumerate(ci):
                        if '0xb00]' in ins.op_str:
                            state_windows.append([insn_record(x) for x in ci[k:k+8]])
                    for reader in closure['state_readers']:
                        va=int(reader['fde'],16)
                        readers.append({'va':hex(va),'fde_end':hex(node.fdes[va]),'sha256':hashlib.sha256(node.read(va,node.size(va))).hexdigest()})
        if name=='maxMarketOrderNtls':
            state='no state operand passed in synchronous arm; indirect callee semantics tracked separately'
        elif readers:
            state='candidate state-reader chain rederived using +0xb00 proximity rule; precise fields and transitive reads unresolved'
        else:
            state='state fields unresolved; no reader resolved by +0xb00 proximity rule (does not mean no reads)'
        lines=[i+1 for i,line in enumerate(http.splitlines()) if 'InfoRequest::'+rust[name] in line or (name=='maxMarketOrderNtls' and 'InfoRequestKind::MaxMarketOrderNtls' in line)]
        if name=='maxMarketOrderNtls':status='200 constant response'
        elif rust[name] not in mentioned:status='500 unsupported'
        elif name in placeholders:status='200 placeholder'
        else:status='200 local-state branch; not synchronized-state equivalence'
        condition={'clearinghouseState':'requires nonempty perps markets; otherwise 500; helper may refuse','openOrders':'helper may refuse','frontendOpenOrders':'helper may refuse','spotClearinghouseState':'helper may refuse','fileSnapshot':'localhost access gate applies'}.get(name,'normal request/access gates apply')
        rows.append({'arm':n,'request':name,'handler':{'dispatcher_entry':arm['entry'],'resume_entry':hex(start),'outer_poll':chain.get('outer_poll'),'embedded_poll':dispatch['drop_states'][arm['states'][0]]['resume_call'] if arm['states'] and not arm['vtables'] else None,'timed_closures':closures},'response_tag_paths':paths,'special_case':special,'reply_layout':layout,'state_reads':{'status':state,'readers':readers,'pointer_load_windows':state_windows},'integration':{'status':status,'condition':condition,'source_lines':lines}})
    if not (len(rows)==55 and len(set(r['request'] for r in rows))==55):
        raise AssertionError()
    if not (sum(r['integration']['status']=='500 unsupported' for r in rows)==44):
        raise AssertionError()
    if not (sum(r['integration']['status']=='200 placeholder' for r in rows)==0):
        raise AssertionError()
    # Raw compact cross-cutting proof: serializer niche and common output store,
    # userFees forwarding, and synchronous outcomeMeta/maxMarketOrderNtls arms.
    ranges=[(0x2f00c3c,0x2f00c62),(0x2975bf2,0x2975c13),(0x29742ca,0x29742ef),(0x2975242,0x2975271),(0x2975da0,0x2975dcd),(0x2976327,0x29763fa),(0x2b7c783,0x2b7c7c4)]
    raw=[]
    for lo,hi in ranges:
        raw.extend(insn_record(i) for i in md.disasm(node.read(lo,hi-lo),lo))
    return {'schema':1,'target_sha256':SHA,'reference_commit':reference,'inputs':bindings,'method':'static ELF, FDE bounds, Capstone x86-64; no normalization, emulation or captured execution','counts':{'requests':55,'constant_response_tag_joins':54,'niche_response_candidates':1,'unsupported_http':44,'http_branches':11,'placeholder_http':0,'full_wire_layouts_proven_by_this_packet':0},'rows':rows,'raw_evidence':raw}

def render(doc):
    out=['# 55-request table', '', 'Reference: `'+doc['reference_commit']+'`. All addresses are unrebased #115 ELF VAs.', '', 'Layout evidence is **partial physical reply layout**, not proof of complete JSON schemas. The JSON file retains exact payload-load instructions, bytes, FDE bounds and hashes. Reader addresses use the prior +0xb00 proximity heuristic; missing readers mean unknown. HTTP status is a static branch classification, subject to gates and helper errors.', '', '| # | Request | Handler arm / poll | Reply index / wrapper → direct callees / literal arguments | State reader candidates | hl-node integration |', '|---:|---|---|---|---|---|']
    for r in doc['rows']:
        h=r['handler'];l=r['reply_layout'];s=r['state_reads'];i=r['integration']
        readers=', '.join(x['va'] for x in s['readers']) or ('no state operand in arm' if r['arm']==13 else 'unknown')
        writers=', '.join(dict.fromkeys(x['target'] for x in l['inner_direct_calls'] if x['target']!='0x2f02850')) or 'no non-common direct callee'
        fields=', '.join(dict.fromkeys(x['text'] for x in l['literal_arguments'])) or 'no local literal arguments recovered'
        out.append(f"| {r['arm']} | {r['request']} | {h['dispatcher_entry']} / {h['outer_poll'] or h['embedded_poll'] or 'synchronous'} | {str(l['index']) + ('?' if r['special_case'] else '')} / {l['wrapper']} → {writers}; {fields}; partial | {readers} | {i['status']}; {i['condition']} |")
    return '\n'.join(out)+'\n'

def require_equal(record, derived):
    if record != derived:
        raise AssertionError("measurements differ")

def main():
    path=HERE/'measurements.json'
    reference=run('git','rev-parse','origin/main') if '--write' in sys.argv else json.loads(path.read_text())['reference_commit']
    doc=derive(reference)
    table=render(doc)
    if '--write' in sys.argv:
        path.write_text(json.dumps(doc,indent=2)+'\n')
        (HERE/'table.md').write_text(table)
    else:
        require_equal(json.loads(path.read_text()),doc)
        if not ((HERE/'table.md').read_text()==table):
            raise AssertionError('table differs')
    # Controls exercise the full deterministic comparator, not target behavior.
    controls=[]
    mutations=[('swapped request',lambda d:d['rows'][0].__setitem__('request','webData2')),('wrong response index',lambda d:d['rows'][36]['reply_layout'].__setitem__('index',36)),('invented state reader',lambda d:d['rows'][13]['state_reads']['readers'].append({'va':'0x1'})),('stale integration',lambda d:d['rows'][27]['integration'].__setitem__('status','200 placeholder')),('removed request',lambda d:d['rows'].pop())]
    for label,mutate in mutations:
        bad=copy.deepcopy(doc);mutate(bad)
        try:
            require_equal(bad,doc)
        except AssertionError:
            controls.append(label)
        else:
            raise AssertionError('accepted corruption '+label)
    # Binary-byte control: change the immediate of webData2's proven tag setter.
    q=module(INPUTS[0],'query_control');node=q.Node();original=node.read
    def altered(va,size):
        data=bytearray(original(va,size));at=0x2973ff8-va
        if 0<=at<len(data):data[at]^=1
        return bytes(data)
    node.read=altered
    mutated=tag_paths(node,0x2973fb9)
    if not (mutated!=doc['rows'][1]['response_tag_paths']):
        raise AssertionError('accepted binary tag corruption')
    controls.append('changed binary response-tag immediate')
    print(json.dumps({'counts':doc['counts'],'controls_rejected':controls,'result':'PASS'},indent=2))

if __name__=='__main__':main()
