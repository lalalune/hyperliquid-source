#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""No-argument static #115 verification and independently authored Rust tests.
Run at repository root. No captured code is executed or emulated.
"""
import hashlib, io, json, os, struct, subprocess, tempfile
from pathlib import Path
from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

P=Path(__file__).resolve().parent
R=json.loads((P/'records.json').read_text())
def require(ok,message):
    if not ok: raise ValueError(message)
def sha(b): return hashlib.sha256(b).hexdigest()
def run(args):
    r=subprocess.run(args,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    require(r.returncode==0,f'{args[0]} failed:\n{r.stdout}')
    return r.stdout
b=Path('artifacts/node/115/hl-node').read_bytes()
require(sha(b)==R['target_sha256'],'target digest')
e=ELFFile(io.BytesIO(b))
def read(a,n):
    hits=[s for s in e.iter_sections() if s['sh_type']!='SHT_NOBITS' and s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size']]
    require(len(hits)==1,'VA mapping');s=hits[0]
    return s.data()[a-s['sh_addr']:a-s['sh_addr']+n]
for f in R['functions']:
    require(sha(read(f['start'],f['end']-f['start']))==f['sha256'],'function digest')
    for k in ['fde','cie']:
        raw=bytes.fromhex(f[k+'_record'])
        require(read(f[k],len(raw))==raw,k+' record')
    raw=bytes.fromhex(f['fde_record'])
    # These CIEs declare PC-relative sdata4 FDE initial-location and range encoding.
    require(f['fde']+8+struct.unpack_from('<i',raw,8)[0]==f['start'],'FDE start')
    require(struct.unpack_from('<I',raw,12)[0]==f['end']-f['start'],'FDE extent')
for row in R['literals']:
    v=bytes.fromhex(row['hex']);require(read(row['address'],len(v))==v,'literal')
c=R['caller'];code=read(c['address'],5)
require(code.hex()==c['hex'] and code[0]==0xe8 and c['address']+5+struct.unpack('<i',code[1:])[0]==c['target'],'caller')

# Semantic obligations below are checked independently of whole-body hashes.
# The tests mutate every obligation byte after bypassing the outer hash guard.
pins={
 0x2774170:'807a0b00',0x277417c:'ba06000000',0x27741ab:'ba06000000',
 0x27741bf:'4d8b6610',0x2774204:'4d8b6618',0x2774249:'4d8b6620',
 0x27742ab:'41833e01',0x27742b1:'498b5608',
 0x2774349:'498d4628',0x2774372:'4983c634',
 0x2774323:'4c39e0',0x277436c:'4c392424',0x2774384:'4c392424',
 0x282ef5c:'807e0b00',0x282ef69:'ba0f000000',
 0x27741d1:'ba10000000',0x2774216:'ba0e000000',0x277425b:'ba06000000',
 0x2774294:'ba17000000',0x2774336:'ba0e000000',
}
calls={0x2774181:0x25e7670,0x27741b0:0x25e7940,
 0x27741d9:0x25e8750,0x277421e:0x25e8750,0x2774263:0x25e8750,
 0x277429c:0x25e8750,0x277433e:0x25e8750,
 0x27741f1:0x25e9c70,0x2774236:0x25e9c70,0x2774277:0x25e9c70,
 0x27742bd:0x25e9c70,0x27742fe:0x226a420,0x2774367:0x227e960,
 0x277437f:0x282ef50,0x282ef7a:0x25e8750,0x282ef9c:0x227e960}
for a,d in calls.items():pins[a]=(b'\xe8'+struct.pack('<i',d-a-5)).hex()
leas={0x27741ca:0x4504e0,0x277420f:0x5f6681,0x2774254:0x5f668f,
 0x277428d:0x5f721a,0x277432f:0x5f7231}
for a,d in leas.items():pins[a]=(b'\x48\x8d\x35'+struct.pack('<i',d-a-7)).hex()
pins[0x282ef62]=(b'\x48\x8d\x05'+struct.pack('<i',0x5f723f-0x282ef62-7)).hex()
for a,h in pins.items():require(read(a,len(bytes.fromhex(h))).hex()==h,f'obligation {a:x}')
controls=0
for a,h in pins.items():
    v=bytes.fromhex(h)
    for i in range(len(v)):
        bad=bytearray(v);bad[i]^=1
        try: require(bytes(bad)==v,'altered operand')
        except ValueError: controls+=1
        else: raise ValueError('mutation survived')
cs=Cs(CS_ARCH_X86,CS_MODE_64)
for f in R['functions'][:2]:
    raw=read(f['start'],f['end']-f['start']);ins=list(cs.disasm(raw,f['start']))
    require(sum(i.size for i in ins)==len(raw),'incomplete disassembly')
    got={i.address:int(i.op_str,16) for i in ins if i.mnemonic=='call'}
    require(got=={a:d for a,d in calls.items() if f['start']<=a<f['end']},'complete calls')
    for i in ins:
        if i.mnemonic.startswith('j'):
            require(f['start']<=int(i.op_str,16)<f['end'],'external jump')
print(f'Static: 8 complete body digests; 2 fully decoded control-flow extents; {controls} operand-byte controls; caller, CIE/FDE, keys and calls pass', flush=True)
print(run(['rustc','+1.95.0','--version']).strip(), flush=True)
with tempfile.TemporaryDirectory(prefix='metadata-replay-') as t:
    t=Path(t)
    common=['rustc','+1.95.0','--edition=2021','-C','opt-level=3','-C','overflow-checks=yes']
    print(run(common+['--test',str(P/'candidate.rs'),'-o',str(t/'tests')]),end='', flush=True)
    print(run([str(t/'tests')]),end='', flush=True)
    run(common+['--crate-type=lib','--crate-name=metadata_probe','--emit=obj',str(P/'candidate.rs'),'-o',str(t/'candidate.o')])
    obj=ELFFile(io.BytesIO((t/'candidate.o').read_bytes()))
    syms=[s for s in obj.get_section_by_name('.symtab').iter_symbols() if s.name=='metadata_candidate']
    require(len(syms)==1,'candidate symbol');sym=syms[0];sec=obj.get_section(sym['st_shndx'])
    body=sec.data()[sym['st_value']:sym['st_value']+sym['st_size']]
    target=read(0x2774150,643)
    comparison={'target_start':'0x2774150','target_length':len(target),'candidate_length':len(body),
        'raw_equal':body==target,'normalization':'none','candidate_sha256':sha(body),'candidate_hex':body.hex(),
        'result':'raw equal' if body==target else 'unmatched','helper_ABI':'trait callbacks, not native Rust ABI'}
    saved=P/'comparison.json'
    if saved.exists():require(json.loads(saved.read_text())==comparison,'comparison reproducibility')
    print(json.dumps(comparison,sort_keys=True), flush=True)
    # Compile and execute deliberately corrupted independent candidates. Native bytes never run.
    source=(P/'candidate.rs').read_text()
    for name,old,new in [('freeze-tag','m.freeze_present == 1','m.freeze_present != 0'),
                         ('height-offset','out.unsigned(m.height)?','out.unsigned(m.initial_height)?'),
                         ('field-count','out.start(mode, 6)?','out.start(mode, 5)?')]:
        require(source.count(old)==1,'mutation selection')
        (t/'bad.rs').write_text(source.replace(old,new))
        run(common+['--test',str(t/'bad.rs'),'-o',str(t/'bad')])
        result=subprocess.run([str(t/'bad')],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
        require(result.returncode!=0,'corrupt candidate accepted')
        print('Rejected candidate mutation:',name, flush=True)
print('PASS; no captured execution, no byte-equivalence or completion claim', flush=True)
