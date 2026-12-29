#!/usr/bin/env python3
"""Static #115 removal-route proof; runs only independent Rust tests, never target."""
import copy, hashlib, importlib.util, io, json, os, struct, subprocess, tempfile
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
UTILITY=ROOT/'research/work-items/RE-010-node115-agent-prune-retain/verify.py'
spec=importlib.util.spec_from_file_location('elf_reader',UTILITY)
v=importlib.util.module_from_spec(spec);spec.loader.exec_module(v)
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START,END,LEAF=0x35bcbf0,0x35bce8d,0x35aad30
FIELDS=(292,526)
def need(ok,msg):
    if not ok:raise AssertionError(msg)
def digest(data):return hashlib.sha256(data).hexdigest()
def dest(body,base,o):return base+o+4+struct.unpack_from('<i',body,o)[0]
def relocs(data,base,length):
    e=ELFFile(io.BytesIO(data));s=e.get_section_by_name('.rela.text');syms=e.get_section(s['sh_link'])
    rows=[]
    for r in s.iter_relocations():
        if base<=r['r_offset']<base+length:
            sym=syms.get_symbol(r['r_info_sym'])
            rows.append(dict(offset=r['r_offset']-base,type=r['r_info_type'],width=4,
                addend=r['r_addend'],symbol=sym.name,symbol_va=sym['st_value'],
                symbol_type=sym['st_info']['type'],symbol_section=e.get_section(sym['st_shndx']).name if isinstance(sym['st_shndx'],int) else sym['st_shndx']))
    return rows

def validate(a,b,rows):
    need(len(a['body'])==len(b['body'])==669,'extent')
    need(len(rows)==2 and sorted(r['offset'] for r in rows)==list(FIELDS),'field set')
    masked={o+j for o in FIELDS for j in range(4)}
    need(all(x==y for i,(x,y) in enumerate(zip(a['body'],b['body'])) if i not in masked),'non-relocation byte')
    for r in rows:
        o=r['offset']
        need((r['type'],r['width'])==(4,4),'PLT32 record')
        need((r['symbol'],r['symbol_type'],r['symbol_section'])==('', 'STT_SECTION', '.text'),'section symbol')
        need(r['symbol_va']+r['addend']==b['leaf']-4,'callee relocation equation')
        for ref in (a,b):
            need(ref['body'][o-1]==0xe8 and dest(ref['body'],ref['base'],o)==ref['leaf'],'direct call binding')
    need(a['base']==START and a['leaf']==LEAF,'target coordinates')

def controls(a,b,rows):
    count=0
    def reject(x,y,z):
        nonlocal count
        try:validate(x,y,z)
        except (AssertionError,struct.error):count+=1;return
        raise AssertionError('accepted corruption')
    for side in (0,1):
        for i in range(669):
            pair=copy.deepcopy([a,b]);buf=bytearray(pair[side]['body']);buf[i]^=1;pair[side]['body']=bytes(buf);reject(*pair,rows)
        for field in ('base','leaf'):
            for delta in (-1,1):
                pair=copy.deepcopy([a,b]);pair[side][field]+=delta;reject(*pair,rows)
        for size in (0,668,670):
            pair=copy.deepcopy([a,b]);pair[side]['body']=(pair[side]['body']+b'\0')[:size];reject(*pair,rows)
    for i in range(2):
        for field in ('offset','type','width','addend','symbol_va'):
            bad=copy.deepcopy(rows);bad[i][field]+=1;reject(a,b,bad)
        for field in ('symbol','symbol_type','symbol_section'):
            bad=copy.deepcopy(rows);bad[i][field]='wrong';reject(a,b,bad)
    reject(a,b,rows[:1]);reject(a,b,rows+[rows[0]])
    bad=copy.deepcopy(rows);bad[1]=copy.deepcopy(bad[0]);reject(a,b,bad)
    return count

def command(cmd,env,log):
    r=subprocess.run(cmd,cwd=ROOT,env=env,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    log.write('$ '+' '.join(cmd)+'\n'+r.stdout);log.flush()
    need(r.returncode==0,'command failed: '+str(cmd)+'\n'+r.stdout[-3000:]);return r.stdout

def main():
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes();need(digest(data)==SHA,'artifact digest')
    target=v.Elf(data,False);need(target.fdes[START]['end']==END,'helper FDE')
    need(target.fdes[LEAF]['end']==0x35ab4da,'leaf FDE')
    need(target.fdes[0x39139b0]['end']==0x3913c00,'extractor FDE')
    caller=target.body(0x39139b0);need(caller[528]==0xe8 and dest(caller,0x39139b0,529)==START,'pending extractor call')
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    ins=list(md.disasm(target.body(START),START));need(sum(i.size for i in ins)==669,'complete decode')
    need([i.address for i in ins if i.mnemonic=='call']==[START+o-1 for o in FIELDS],'all calls accounted')
    boundaries={i.address for i in ins}
    edges=[]
    for i in ins:
        if i.mnemonic.startswith('j'):
            endpoint=int(i.op_str,16);need(endpoint in boundaries,'branch boundary');edges.append([i.address,endpoint])
    work=ROOT/'work/w39-pending-remove-route';work.mkdir(parents=True,exist_ok=True)
    env=dict(os.environ,CARGO_BUILD_JOBS='2');outputs=[]
    with tempfile.TemporaryDirectory(dir=work) as tmp,(work/'build.log').open('w') as log:
        tmp=Path(tmp);env['CARGO_HOME']=str(tmp/'cargo-home')
        for i in range(2):
            out=tmp/str(i)
            command(['cargo','+1.95.0','rustc','--offline','--locked','--release','--jobs','2','--manifest-path',str(HERE/'probe/Cargo.toml'),'--target-dir',str(out),'--','-Clink-arg=-Wl,--emit-relocs'],env,log)
            outputs.append(v.Elf((out/'release/agent_prune_probe').read_bytes(),True))
        result=command(['cargo','+1.95.0','test','--offline','--locked','--release','--jobs','2','--manifest-path',str(HERE/'probe/Cargo.toml'),'--target-dir',str(tmp/'tests'),'--','--test-threads=1'],env,log)
        need('4 passed; 0 failed' in result,'four Rust tests')
    need(outputs[0].table('.text')==outputs[1].table('.text'),'two-build text')
    records=[]
    for probe in outputs:
        base,=[a for a,ns in probe.names.items() if any('18remove_kv_tracking' in n for n in ns)]
        rows=relocs(probe.data,base,probe.size[base]);leaf=dest(probe.body(base),base,292)
        a=dict(base=START,body=target.body(START),leaf=LEAF);b=dict(base=base,body=probe.body(base),leaf=leaf)
        validate(a,b,rows)
        need(probe.size[leaf]==1962 and any('14remove_leaf_kv' in n for n in probe.names[leaf]),'leaf identity')
        leaf_rows=relocs(probe.data,leaf,1962)
        diagnostic=v.compare(probe.body(leaf),target.body(LEAF),leaf_rows)
        need(diagnostic['relocation_qualified'],'leaf diagnostic bytes')
        records.append(dict(base=base,leaf=leaf,body_hex=b['body'].hex(),body_sha256=digest(b['body']),
            text_sha256=digest(probe.table('.text')),relocations=rows,comparison=v.compare(b['body'],a['body'],rows),
            controls=controls(a,b,rows),leaf_diagnostic=diagnostic,leaf_unclosed_relocations=leaf_rows))
    need(records[0]==records[1],'two-build records')
    prior=json.loads((HERE/'prior-records.json').read_text(encoding="utf-8"))
    for path,h in prior['source_hashes'].items():
        if 'pending-lower-bound' not in path:need(digest((ROOT/path).read_bytes())==h,'prior dependency drift')
    files=[UTILITY,HERE/'probe/Cargo.toml',HERE/'probe/Cargo.lock',HERE/'probe/src/main.rs',HERE/'tests.rs']
    files+=sorted((ROOT/'research/work-items/RE-010-node115-agent-prune-retain/probe/found').rglob('*.rs'))
    files+=[ROOT/'research/work-items/RE-010-node115-agent-prune-retain/probe/found/Cargo.toml']
    sec,=[s for s in target.secs if s['name']=='.text']
    record=dict(target_sha256=SHA,target_fde=target.fdes[START],leaf_fde=target.fdes[LEAF],
        file_offset=START-sec['address']+sec['offset'],target_body_sha256=digest(a['body']),
        pending_extractor_call=0x39139b0+528,branches=edges,
        sources={str(p.relative_to(ROOT)):digest(p.read_bytes()) for p in files},
        rustc=subprocess.check_output(['rustc','+1.95.0','--version'],text=True).strip(),result=records[0])
    asm='\n'.join(f'{i.address:08x} {i.bytes.hex():30s} {i.mnemonic} {i.op_str}'.rstrip() for i in ins)+'\n'
    encoded=json.dumps(record,indent=2)+'\n'
    if os.environ.get('CAPTURE_REMOVE_ROUTE')=='1':
        (HERE/'records.json').write_text(encoded, encoding="utf-8");(HERE/'observations.asm').write_text(asm, encoding="utf-8")
    saved=json.loads((HERE/'records.json').read_text(encoding="utf-8"))
    need({k:x for k,x in saved.items() if k!='result'}=={k:x for k,x in record.items() if k!='result'},'static record drift')
    for k in ('bytes','relocation_bytes','non_relocation_bytes','equal_non_relocation_bytes','relocation_qualified'):
        need(saved['result']['comparison'][k]==record['result']['comparison'][k],'comparison drift')
    need(saved['result']['controls']==record['result']['controls'],'controls drift')
    need((HERE/'observations.asm').read_text(encoding="utf-8")==asm,'assembly drift')
    (work/'latest-records.json').write_text(encoded, encoding="utf-8")
    print(json.dumps(dict(status='PASS',target=SHA,helper=hex(START),bytes=669,non_relocation_equal=661,
        resolved_direct_calls=2,builds=2,rust_tests=4,rejected_controls=records[0]['controls'],
        leaf_diagnostic_equal=1870,leaf_unclosed_fields=len(leaf_rows),prior_dependencies='unchanged')))
if __name__=='__main__':main()
