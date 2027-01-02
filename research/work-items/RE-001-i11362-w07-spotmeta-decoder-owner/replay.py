#!/usr/bin/env python3
"""MIT. Offline ownership evidence; never executes target. Run from repository root."""
import bisect, hashlib, json, re, struct, sys
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile
P = Path(__file__).resolve().parent
ROOT = P.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from fde_extents import fde_extents
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x40a9490, 0x40b0d7e

def collect():
    path = ROOT / 'artifacts/node/115/hl-node'
    data = path.read_bytes()
    if not (hashlib.sha256(data).hexdigest() == SHA):
        raise AssertionError('target digest mismatch')
    with path.open('rb') as f:
        elf = ELFFile(f)
        sections = [(s.name, s['sh_addr'], s['sh_offset'], s['sh_size']) for s in elf.iter_sections()]
        symbols = elf.get_section_by_name('.dynsym')
        external = {r['r_offset']: symbols.get_symbol(r['r_info_sym']).name for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_sym']}
        rel = {r['r_offset']: r['r_addend'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type'] == 8}
    def off(va):
        return next(o + va - a for n,a,o,z in sections if a and a <= va < a+z)
    def raw(va, n):
        at = off(va); return data[at:at+n]
    def text_pair(va):
        if va not in rel: return None
        try:
            n = struct.unpack('<Q', raw(va+8,8))[0]
            if not 1 <= n <= 256: return None
            b = raw(rel[va], n)
            if not all(32 <= c < 127 for c in b): return None
            return {'pair':hex(va), 'text_va':hex(rel[va]), 'length':n,'text':b.decode(), 'raw_pair':raw(va,16).hex()}
        except (StopIteration,struct.error): return None
    _, records, _ = fde_extents(data)
    fdes = sorted((r['start'], r['end']) for r in records if r['section']=='.text')
    starts = [s for s,e in fdes]; ends = dict(fdes)
    if not (ends[START] == END):
        raise AssertionError()
    def owner(va):
        i = bisect.bisect_right(starts, va)-1
        return starts[i] if i>=0 and va<fdes[i][1] else None
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    def instructions(start): return list(md.disasm(raw(start,ends[start]-start),start))
    def refs(ins):
        result=[]
        for op in ins.operands:
            if op.type == capstone.x86.X86_OP_MEM and op.mem.base==capstone.x86.X86_REG_RIP:
                result.append(ins.address+ins.size+op.mem.disp)
        return result
    def row(ins): return {'va':hex(ins.address),'bytes':ins.bytes.hex(),'asm':ins.mnemonic+' '+ins.op_str}
    # Candidate rel32 references are only accepted after decoding from their FDE start.
    candidates=set()
    for opcode in (b'\xe8', b'\xe9'):
        pos=0
        for n,a,o,z in sections:
            if n != '.text': continue
            chunk=data[o:o+z]
            while True:
                pos=chunk.find(opcode,pos)
                if pos<0: break
                if pos+5<=len(chunk) and a+pos+5+struct.unpack_from('<i',chunk,pos+1)[0]==START:
                    source=owner(a+pos)
                    if source is not None: candidates.add(source)
                pos+=1
    incoming=[]
    for source in sorted(candidates):
        for ins in instructions(source):
            if ins.mnemonic in ('call','jmp') and ins.op_str==hex(START): incoming.append({'caller':hex(source),**row(ins)})
    # Static relocated references: no claim of exhaustive register-indirect callers.
    pointers=[{'place':hex(p),'target':hex(t)} for p,t in sorted(rel.items()) if START<=t<END]
    def inspect(start):
        instr=instructions(start); calls=[]; strings=[]; locations=[]; excerpts=[]; direct_data=[]
        for ins in instr:
            rr=refs(ins)
            if ins.mnemonic in ('call','jmp'):
                dest=None
                if ins.operands and ins.operands[0].type==capstone.x86.X86_OP_IMM: dest=ins.operands[0].imm
                elif rr: dest=rel.get(rr[0])
                if dest is None or not start<=dest<ends[start]: calls.append({**row(ins),'target':hex(dest) if dest is not None else None,'external':external.get(rr[0]) if rr else None})
            for r in rr:
                if any(n=='.rodata' and a<=r<a+z for n,a,o,z in sections):
                    b=raw(r,80)
                    direct_data.append({**row(ins),'data_va':hex(r),'prefix_hex':b.hex(),'printable_prefix':b.decode('ascii',errors='replace')})
                pair=text_pair(r)
                if pair:
                    strings.append({**row(ins),**pair})
                    if pair['text'].endswith('.rs'):
                        line,col=struct.unpack('<II',raw(r+16,8))
                        locations.append({**row(ins),**pair,'line':line,'column':col})
            if ins.address<start+0xf0 or ins.address>=ends[start]-32 or any(abs(ins.address-int(c['va'],16))<40 for c in incoming): excerpts.append(row(ins))
        return {'start':hex(start),'end':hex(ends[start]),'bytes':ends[start]-start,'sha256':hashlib.sha256(raw(start,ends[start]-start)).hexdigest(),'instructions':len(instr),'decoded_bytes':sum(i.size for i in instr),'calls':calls,'direct_data':direct_data,'strings':strings,'locations':locations,'excerpts':excerpts}
    # All FDEs: find literal address-taking of the entry and report decode gaps.
    lite=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    taken=[]; gaps=[]
    rip=re.compile(r'\[rip ([+-]) (0x[0-9a-f]+|\d+)\]')
    for start,end in fdes:
        reached=start
        for va,size,name,ops in lite.disasm_lite(raw(start,end-start),start):
            reached=va+size
            match=rip.search(ops)
            ref=None
            if match:
                delta=int(match[2],0); ref=va+size+(delta if match[1]=='+' else -delta)
            if name not in ('call','jmp') and (ref==START or re.search(r'(?<![0-9a-f])0x40a9490(?![0-9a-f])',ops)):
                taken.append({'owner':hex(start),'va':hex(va),'asm':name+' '+ops})
        if reached!=end:gaps.append({'start':hex(start),'undecoded':end-reached})
    target=inspect(START)
    if not (target['decoded_bytes']==END-START):
        raise AssertionError()
    if not (not gaps):
        raise AssertionError('incomplete FDE decoding')
    if not ('struct SpotMeta with 14 elements' in {x['text'] for x in target['strings']}):
        raise AssertionError()
    callers=[inspect(s) for s in sorted({int(r['caller'],16) for r in incoming})]
    return {'target_sha256':SHA,'fde':next(r for r in records if r['start']==START),'address_taken':taken,'full_fde_scan_gaps':gaps,'text_fdes':len(fdes),'target':target,'incoming_rel32':incoming,'relocated_pointers':pointers,'callers':callers}

def main():
    result=collect()
    encoded=json.dumps(result,indent=2,sort_keys=True)+'\n'
    if sys.argv[1:]==['--write']:
        (P/'measurements.json').write_text(encoded)
    else:
        if not (json.loads((P/'measurements.json').read_text())==result):
            raise AssertionError('evidence differs')
        def compare(saved):
            if saved != result: raise ValueError('evidence differs')
        trials=[]
        for key,value in [('target_sha256','0'*64),('incoming_rel32',[]),('fde',{}),('relocated_pointers',[{'place':'0x0','target':hex(START)}])]:
            altered=json.loads(encoded); altered[key]=value; trials.append(altered)
        rejected=0
        for trial in trials:
            try: compare(trial)
            except ValueError: rejected+=1
        if not (rejected==4):
            raise AssertionError()
        print('PASS: 4/4 saved-evidence corruption controls rejected (digest, FDE, caller, data pointer).')
        print('PASS: target SHA, actual FDE, complete target decode, calls, rel32 callers, relocated data and strings replayed.')
    print(json.dumps({'extent':[result['target']['start'],result['target']['end']], 'calls':len(result['target']['calls']),'callers':result['incoming_rel32'],'locations':sorted({x['text'] for x in result['target']['locations']}),'strings':sorted({x['text'] for x in result['target']['strings']})},indent=2))
if __name__=='__main__': main()
