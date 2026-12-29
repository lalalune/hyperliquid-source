#!/usr/bin/env python3
"""Offline no-argument #115 static/independent-Rust replay. MIT."""
import hashlib, io, itertools, json, pathlib, re, struct, subprocess, sys, tempfile
import capstone
from elftools.elf.elffile import ELFFile
P=pathlib.Path(__file__).resolve().parent
ROOT=P.parents[2]
sys.path.insert(0,str(ROOT/'tools'))
from bole_rate115 import load_image
START,END=0x15642f0,0x1564395
SITES=[0x28d237e,0x2acea6c,0x2acf17a,0x2ad2a75,0x2ad314d,0x53917ec,0x539c60c,0x5a695f3,0x5a69661]
def sha(b):return hashlib.sha256(b).hexdigest()
def run(args,**kw):return subprocess.check_output(list(map(str,args)),**kw)
def need(x,msg):
    if not x:raise AssertionError(msg)
def object_record(path):
    elf=ELFFile(io.BytesIO(path.read_bytes())); section=elf.get_section_by_name('.text.elapsed'); body=section.data()
    rels=[]
    for r in elf.get_section_by_name('.rela.text.elapsed').iter_relocations():
        sym=elf.get_section_by_name('.symtab').get_symbol(r['r_info_sym'])
        entry=dict(offset=r['r_offset'],type=r['r_info_type'],addend=r['r_addend'],symbol=sym.name)
        if isinstance(sym['st_shndx'],int):
            data=elf.get_section(sym['st_shndx']).data(); off=sym['st_value']
            # Compiler constants have no st_size: use next symbol or section end.
            ends=[s['st_value'] for s in elf.get_section_by_name('.symtab').iter_symbols() if s['st_shndx']==sym['st_shndx'] and s['st_value']>off]
            entry['data']=data[off:min(ends,default=len(data))].hex()
        rels.append(entry)
    return dict(length=len(body),sha256=sha(body),body=body.hex(),relocations=rels)
def main():
    record='--record' in sys.argv
    image=load_image(); need(image.exact_fde(START)==(START,END),'full FDE')
    off=image.offset(START); body=image.blob[off:off+END-START]
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
    instructions=list(md.disasm(body,START)); need(sum(i.size for i in instructions)==len(body),'complete decode')
    calls={i.address:i.operands[0].imm for i in instructions if i.mnemonic=='call'}
    need(calls=={0x1564301:0x5c842e0,0x1564324:0x5c84210},'clock/difference edges')
    need(image.relative()[0x64e1230]==START,'incoming slot')
    bypc={i.address:i for i in instructions}; todo=[START]; visited=set();edges=[]
    while todo:
        pc=todo.pop()
        if pc in visited:continue
        visited.add(pc);i=bypc[pc]
        if i.mnemonic=='ret':continue
        nexts=[pc+i.size]
        if i.group(capstone.CS_GRP_JUMP):nexts.append(i.operands[0].imm)
        for dest in nexts:need(dest in bypc,'CFG boundary');todo.append(dest);edges.append([hex(pc),hex(dest)])
    need(len(visited)==len(instructions),'all instructions reachable')
    contexts=[]; excerpts=[]
    for site in SITES:
        lo,hi=image.fde(site);data=image.blob[image.offset(lo):image.offset(lo)+hi-lo]
        ins=list(md.disasm(data,lo));ix=next(k for k,i in enumerate(ins) if i.address==site);i=ins[ix]
        need(i.mnemonic=='call' and i.operands[0].mem.base==capstone.x86.X86_REG_RIP and i.address+i.size+i.disp==0x64e1230,'incoming call boundary')
        contexts.append(dict(site=hex(site),fde=[hex(lo),hex(hi)],sha256=sha(data)))
        excerpts.extend(f'{x.address:x} {bytes(x.bytes).hex()} {x.mnemonic} {x.op_str}' for x in ins[max(0,ix-(14 if site==0x5a695f3 else 4)):ix+3])
    # Independently replay the complete .text GNU linear-disassembly reference census.
    proc=subprocess.Popen(['objdump','-d','-j','.text','-Mintel','--no-show-raw-insn',str(ROOT/'artifacts/node/115/hl-node')],stdout=subprocess.PIPE,text=True)
    census=[]
    for line in proc.stdout:
        if re.search(r'\b(?:15642f0|64e1230)\b',line.partition(':')[2]) and re.match(r'\s*[0-9a-f]+:',line):census.append(line.strip())
    need(proc.wait()==0,'objdump census')
    need([int(s.split(':')[0],16) for s in census]==SITES,'complete direct/RIP reference census')
    target=dict(start=hex(START),end=hex(END),file_offset=hex(off),sha256=sha(body),bytes=body.hex(),edges=sorted(edges),contexts=contexts,census=census)
    # Independent big-integer / binary64 boundary fixtures, including invalid helper outputs.
    rows=[]
    for tag,sec,ns in itertools.product([0,1,2,255,256,257,2**64-1],[0,1,2**32-1,2**32,2**53-1,2**53+1,2**63,2**64-1],[0,1,499999999,999999999,2**31-1,2**31,2**32-1]):
        signed_ns=ns if ns<2**31 else ns-2**32
        value=float(sec)+float(signed_ns)/1e9 if tag%256==0 else 0.0
        bits=struct.pack('>d',value).hex()
        rows.append(f'-9223372036854775808 999999999 9223372036854775807 1 {tag} {sec} {ns} {bits}\n')
    fixtures=''.join(rows).encode()
    (ROOT/'work').mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='elapsed-abi-',dir=ROOT/'work') as temp:
        work=pathlib.Path(temp);cmd=['rustc','+1.95.0','--edition=2021','-C','opt-level=3']
        objects=[]
        for name in ['a','b']:
            path=work/(name+'.o');run(cmd+['--crate-type=lib','--emit=obj',P/'helper.rs','-o',path]);objects.append(object_record(path))
        need(objects[0]==objects[1],'two-build full body/relocations')
        compiled=objects[0]
        need([r['symbol'] for r in compiled['relocations'] if r['type']==9]==['clock_sample','difference'],'compiler helper ABI edges')
        constants=[r['data'] for r in compiled['relocations'] if 'data' in r]
        target_constants=[image.blob[image.offset(a):image.offset(a)+n].hex() for a,n in [(0x451210,16),(0x450170,16),(0x458d50,8),(0x459010,8)]]
        need(constants==target_constants,'four constant pools bind without masks')
        run(cmd+[P/'probe.rs','-o',work/'probe']);print(run([work/'probe'],input=fixtures).decode().strip())
        source=(P/'helper.rs').read_text(encoding="utf-8");probe=(P/'probe.rs').read_text(encoding="utf-8");(work/'probe.rs').write_text(probe, encoding="utf-8")
        mutations=[('clock id','clock_sample(1)','clock_sample(0)'),('argument order','&now, &start','&start, &now'),('tag width','result.tag as u8 == 0','result.tag == 0'),('fraction signedness','(result.nanos as i32) as f64','result.nanos as f64'),('divisor','1_000_000_000.0','1_000_000.0'),('unsigned seconds','result.seconds as f64','(result.seconds as i64) as f64')]
        for label,old,new in mutations:
            need(old in source,'mutation site');(work/'helper.rs').write_text(source.replace(old,new), encoding="utf-8")
            run(cmd+[work/'probe.rs','-o',work/'mutant']);r=subprocess.run([work/'mutant'],input=fixtures,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            need(r.returncode!=0,'undetected '+label)
        print('PASS six compiled source corruption controls')
        compiler_dis=run(['objdump','-dr','-Mintel',work/'a.o']).decode();compiler_dis=compiler_dis.replace(str(work/'a.o'),'candidate.o')
        compiler_dis='\n'.join(line.rstrip() for line in compiler_dis.splitlines())+'\n'
    result=dict(target=target,compiler=compiled,fixture_count=len(rows),fixture_sha256=sha(fixtures),comparison='extent-mismatch; no aligned-byte credit or masks',tools=dict(rust=run(['rustc','+1.95.0','-V']).decode().strip(),capstone=capstone.__version__,objdump=run(['objdump','--version']).decode().splitlines()[0]))
    raw='\n'.join(f'{i.address:x} {bytes(i.bytes).hex()} {i.mnemonic} {i.op_str}' for i in instructions)+'\n\nSelected callers (bounded slices):\n'+'\n'.join(excerpts)+'\n'
    raw='\n'.join(line.rstrip() for line in raw.splitlines())+'\n'
    if record:
        (P/'observations.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8");(P/'target-disassembly.txt').write_text(raw, encoding="utf-8");(P/'compiler-disassembly.txt').write_text(compiler_dis, encoding="utf-8")
    else:
        need(json.loads((P/'observations.json').read_text(encoding="utf-8"))==result,'frozen full observations')
        need((P/'target-disassembly.txt').read_text(encoding="utf-8")==raw,'original instructions')
        need((P/'compiler-disassembly.txt').read_text(encoding="utf-8")==compiler_dis,'compiler disassembly')
    # Evidence integrity controls below the full-image authentication guard.
    frozen=bytes.fromhex(json.loads((P/'observations.json').read_text(encoding="utf-8"))['target']['bytes'])
    for j in range(len(body)):
        bad=bytearray(body);bad[j]^=1;need(bytes(bad)!=frozen,'byte mutation')
    try:image.exact_fde(START+1)
    except Exception:pass
    else:raise AssertionError('interior boundary accepted')
    need(image.fde_ends[START]!=END+1,'extended boundary')
    print(f'PASS complete target FDE {len(body)} bytes / {len(instructions)} instructions; candidate {compiled["length"]} bytes, two builds')
    print(f'PASS nine incoming slot calls; four exact constant pools; {len(body)} evidence byte controls and two boundary controls')
    print('LIMIT: extent mismatch; helpers mocked, not executed; no full identity credit')
if __name__=='__main__':main()
