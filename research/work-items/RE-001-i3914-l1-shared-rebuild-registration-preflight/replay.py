#!/usr/bin/env python3
"""Offline static evidence, authored Rust tests, and mutation controls; no target execution."""
import hashlib, json, subprocess, tempfile, pathlib, sys, shutil
from io import BytesIO
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
P = pathlib.Path(__file__).resolve().parent
ROOT = P.parents[2]
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SRC = 'src/node115-token-id/name-gate/src/preflight.rs'
TEST = 'src/node115-token-id/name-gate/tests/preflight.rs'

def digest(b): return hashlib.sha256(b).hexdigest()
def run(args, cwd=ROOT):
    r = subprocess.run(args, cwd=cwd, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if not (r.returncode == 0):
        raise AssertionError(r.stdout)
    return r.stdout

def collect():
    raw = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    if not (digest(raw) == SHA):
        raise AssertionError()
    e = ELFFile(BytesIO(raw))
    def data(a,n):
        s=next(s for s in e.iter_sections() if s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size'])
        return s.data()[a-s['sh_addr']:a-s['sh_addr']+n]
    ranges={f['initial_location']: f['address_range'] for f in e.get_dwarf_info().EH_CFI_entries() if isinstance(f,FDE)}
    if not (ranges[0x3c48b40]==0x6d2):
        raise AssertionError()
    md=Cs(CS_ARCH_X86,CS_MODE_64)
    body=data(0x3c48b40,0x6d2)
    ins=list(md.disasm(body,0x3c48b40))
    if not (sum(i.size for i in ins)==len(body)):
        raise AssertionError()
    starts={i.address for i in ins}
    cfg=[]
    for i in ins:
        if i.mnemonic.startswith('j') and i.op_str.startswith('0x'):
            dest=int(i.op_str,16)
            if not (dest in starts):
                raise AssertionError()
            cfg.append([hex(i.address),i.mnemonic,hex(dest)])
    phase=data(0x3c48b8a,0x3c48c4c-0x3c48b8a)
    decoded=list(md.disasm(phase,0x3c48b8a))
    if not (sum(i.size for i in decoded)==len(phase)):
        raise AssertionError()
    slots=[]
    for s in e.iter_sections():
        if s['sh_type']=='SHT_RELA':
            for r in s.iter_relocations():
                if r['r_offset']==0x64e69b8:
                    slots.append(dict(slot=hex(r['r_offset']),type=r['r_info_type'],target=hex(r['r_addend'])))
    if not (slots==[dict(slot='0x64e69b8',type=8,target='0x421a8b0')]):
        raise AssertionError()
    literals=[dict(address=hex(a),length=n,text=data(a,n).decode()) for a,n in [(0x7bc08e,56),(0x7bc1d5,51),(0x7bc1af,38)]]
    anchors={hex(a):data(a,n).hex() for a,n in [(0x3c48b90,11),(0x3c48b9b,4),(0x3c48bc3,8),(0x3c48c10,6),(0x3c48c16,10),(0x3c48c47,5)]}
    support=[dict(start=hex(a),end=hex(b),hex=data(a,b-a).hex()) for a,b in [(0x3c48b54,0x3c48b8a),(0x3c49046,0x3c49095)]]
    return dict(support=support,target_sha256=SHA,fde=[hex(0x3c48b40),hex(0x3c49212)],body_sha256=digest(body),phase_start='0x3c48b8a',phase_end='0x3c48c4c',phase_hex=phase.hex(),anchors=anchors,cfg=cfg,slots=slots,literals=literals,sources={x:digest((ROOT/x).read_bytes()) for x in [SRC,TEST]}), decoded

def validate(r):
    if not (r['target_sha256']==SHA):
        raise AssertionError()
    if not (r['fde']==['0x3c48b40','0x3c49212']):
        raise AssertionError()
    if not (r['slots']==[dict(slot='0x64e69b8',type=8,target='0x421a8b0')]):
        raise AssertionError()
    raw=bytes.fromhex(r['phase_hex'])
    for a,h in r['anchors'].items():
        off=int(a,16)-int(r['phase_start'],16)
        if not (raw[off:off+len(bytes.fromhex(h))]==bytes.fromhex(h)):
            raise AssertionError()
    if not (r['anchors']['0x3c48b90']=='498d4fcd4883f9ce0f92c1'):
        raise AssertionError()
    if not (r['anchors']['0x3c48bc3']=='483da0860100761d'):
        raise AssertionError()
    if not (r['anchors']['0x3c48c16']=='6681bc24a0000000a201'):
        raise AssertionError()

r,ins=collect()
validate(r)
for literal in r['literals']:
    if not (literal['text'] in (ROOT/SRC).read_text()):
        raise AssertionError()
if '--record' in sys.argv:
    (P/'records.json').write_text(json.dumps(r,indent=2)+'\n')
    (P/'observations.asm').write_text('\n'.join(f'{i.address:x}: {i.bytes.hex():24} {i.mnemonic} {i.op_str}' for i in ins)+'\n')
else:
    if not (r==json.loads((P/'records.json').read_text())):
        raise AssertionError('evidence or source drift')
static=0
for change in ['digest','fde','callee','opcode','length','fee','tag']:
    x=json.loads(json.dumps(r))
    if change=='digest': x['target_sha256']='0'*64
    elif change=='fde': x['fde'][1]='0x3c49213'
    elif change=='callee': x['slots'][0]['target']='0x421a8b1'
    elif change=='opcode': x['phase_hex']='00'+x['phase_hex'][2:]
    else:
        key={'length':'0x3c48b90','fee':'0x3c48bc3','tag':'0x3c48c16'}[change]
        x['anchors'][key]='00'+x['anchors'][key][2:]
    try:
        validate(x)
        if not (x==r):
            raise AssertionError()
    except AssertionError: static+=1
    else: raise AssertionError('survived static control: '+change)
print('Static controls rejected:',static)
print(run(['rustc','--version']).strip())
work=ROOT/'work'; work.mkdir(exist_ok=True)
with tempfile.TemporaryDirectory(prefix='preflight-',dir=work) as td:
    out=pathlib.Path(td)
    for opt in ['0','3']:
        exe=out/('test'+opt)
        run(['rustc','--edition=2021','--test',TEST,'-C','opt-level='+opt,'-o',str(exe)])
        print(run([str(exe)]).strip())
    original=(ROOT/SRC).read_text()
    mutations=[('lower','1..=50','0..=50'),('upper','1..=50','1..=51'),('fee','> 100_000','>= 100_000'),('tag','== 0x1a2','== 0xa2'),('optional','if let Some(len) = full_name_len','if let Some(len) = Some(full_name_len.unwrap_or(0))')]
    for name,a,b in mutations:
        base=out/name
        (base/'src').mkdir(parents=True); (base/'tests').mkdir()
        if not (original.count(a)==1):
            raise AssertionError()
        (base/'src/preflight.rs').write_text(original.replace(a,b))
        shutil.copyfile(ROOT/TEST,base/'tests/preflight.rs')
        exe=base/'tests-bin'
        run(['rustc','--edition=2021','--test',str(base/'tests/preflight.rs'),'-o',str(exe)])
        p=subprocess.run([str(exe)],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
        if not (p.returncode!=0 and 'test result: FAILED' in p.stdout):
            raise AssertionError(name)
    print('Compiled Rust mutants rejected:',len(mutations))
print('PASS: static #115 preflight evidence and authored Rust controls')
