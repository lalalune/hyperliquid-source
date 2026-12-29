#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Static evidence and authored Rust tests only. No captured code execution."""
import hashlib, io, json, pathlib, struct, subprocess, sys, tempfile
sys.dont_write_bytecode = True
ROOT = pathlib.Path(__file__).resolve().parents[3]
P = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT/'tools'))
from fde_extents import fde_extents
from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
TARGET='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
# Full adapter, plus caller-to-gate dataflow, not entire parent functions.
RANGES=[(0x57c3920,0x57c3a51),(0x50d9f48,0x50d9f90),
        (0x50d9fa7,0x50d9fdb),(0x595b0d4,0x595b112),(0x57c3e2b,0x57c3e78),
        (0x57c40b3,0x57c40d3)]
def need(ok, why):
    if not ok: raise ValueError(why)
def sha(b): return hashlib.sha256(b).hexdigest()
def inspect(data):
    elf=ELFFile(io.BytesIO(data))
    def read(a,n):
        for s in elf.iter_segments():
            if s['p_type']=='PT_LOAD' and s['p_vaddr']<=a and a+n<=s['p_vaddr']+s['p_filesz']:
                off=s['p_offset']+a-s['p_vaddr']; return data[off:off+n]
        raise ValueError('unmapped VA')
    rel={r['r_offset']:r for r in elf.get_section_by_name('.rela.dyn').iter_relocations()}
    md=Cs(CS_ARCH_X86,CS_MODE_64)
    windows=[]
    for lo,hi in RANGES:
        b=read(lo,hi-lo); ins=list(md.disasm(b,lo))
        need(sum(i.size for i in ins)==len(b),'disassembly gap')
        windows.append({'start':hex(lo),'end':hex(hi),'sha256':sha(b),
                        'instructions':[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str] for i in ins]})
    fields=[]
    for a in [0x64b0998,0x64b09a8]:
        r=rel[a]; need(r['r_info_type']==8,'field relocation kind')
        n=struct.unpack('<Q',read(a+8,8))[0]
        fields.append({'slot':hex(a),'pointer':hex(r['r_addend']),'length':n,
                       'text':read(r['r_addend'],n).decode()})
    need([f['text'] for f in fields]==['hyperliquid_index','c'],'schema')
    need(read(0x935f75,20)==b'IndexedArtifactSerde','struct name')
    need(read(0x935f9b,15)==b'invalid content','rejection text')
    need(read(0x93a9ad,12)==b'NodeMetadata','content type')
    # Call through wrapper slot: do not interpret authentication helpers.
    calls=[]
    for w in windows:
        for address,raw,mn,op in w['instructions']:
            if mn=='call':
                a=int(address,16); b=bytes.fromhex(raw)
                if b[0]==0xe8: calls.append([address,hex(a+5+struct.unpack('<i',b[1:])[0])])
                elif b[:2]==b'\xff\x15':
                    slot=a+6+struct.unpack('<i',b[2:])[0]; rr=rel[slot]
                    calls.append([address,hex(slot),rr['r_info_type'],hex(rr['r_addend'])])
    return {'windows':windows,'fields':fields,'calls':calls}
def run(args,**kw): return subprocess.run(args,cwd=ROOT,text=True,capture_output=True,**kw)
def main():
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes()
    need(sha(data)==TARGET,'target digest')
    actual=inspect(data)
    _,fdes,_=fde_extents(data)
    bounds={f['start']:f['end'] for f in fdes}
    need(bounds.get(0x57c3920)==0x57c3a51,'adapter FDE')
    actual['fde']=['0x57c3920','0x57c3a51']
    actual['containing_fdes']=[]
    for lo,hi in RANGES:
        owners=[f for f in fdes if f['start']<=lo and hi<=f['end']]
        need(len(owners)==1,'unique containing FDE')
        actual['containing_fdes'].append([hex(owners[0]['start']),hex(owners[0]['end'])])
    actual['target']=TARGET
    if '--record' in sys.argv:
        (P/'measurements.json').write_text(json.dumps(actual,indent=2)+'\n', encoding="utf-8")
    need(actual==json.loads((P/'measurements.json').read_text(encoding="utf-8")),'frozen evidence drift')
    # Verify frozen instruction stream catches each single-byte corruption.
    # This is evidence integrity, not behavioral execution of the native image.
    controls=0
    md=Cs(CS_ARCH_X86,CS_MODE_64)
    def check_window(blob, window):
        lo=int(window['start'],16)
        decoded=[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str] for i in md.disasm(blob,lo)]
        need(sha(blob)==window['sha256'] and decoded==window['instructions'], 'window changed')
    for window in actual['windows']:
        blob=b''.join(bytes.fromhex(row[1]) for row in window['instructions'])
        check_window(blob,window)
        for address,_,_,_ in window['instructions']:
            offset=int(address,16)-int(window['start'],16)
            changed=bytearray(blob); changed[offset]^=1
            try: check_window(bytes(changed),window)
            except ValueError: controls+=1
            else: raise ValueError('instruction corruption escaped')
    source=(P/'adapter.rs').read_text(encoding="utf-8")
    mutants=[('success-tag','if tag == 2','if tag == 3'),
      ('parser-error','if tag == 7','if tag == 6'),
      ('index-offset','value.word(176)','value.word(168)'),
      ('content-offset','value.0[8..48].try_into()','value.0[16..56].try_into()'),
      ('cleanup-width','tag as u32 == 5','tag == 5'),
      ('element-width','capacity.wrapping_mul(40)','capacity.wrapping_mul(32)'),
      ('zero-capacity','} else if capacity != 0 {','} else if true {'),
      ('nested-niche','h.drop_nested(&value.0[32..]);','{}')]
    logs=[]
    with tempfile.TemporaryDirectory(prefix='.replay-',dir=P) as tmp:
        tmp=pathlib.Path(tmp)
        for label,old,new in [('baseline','','')]+mutants:
            path=tmp/(label+'.rs'); path.write_text(source if label=='baseline' else source.replace(old,new,1), encoding="utf-8")
            exe=tmp/label
            build=run(['rustc','+1.95.0','--edition=2024','--test','-C','opt-level=2',str(path),'-o',str(exe)])
            need(build.returncode==0,'compile '+label+build.stderr)
            test=run([str(exe),'--test-threads=1'])
            logs.append({'case':label,'exit':test.returncode,'stdout':test.stdout,'stderr':test.stderr})
            need(test.returncode==(0 if label=='baseline' else 101),'unexpected test result '+label)
    report={'static_instructions':controls,'tests':logs,'rustc':run(['rustc','+1.95.0','--version']).stdout.strip()}
    if '--record' in sys.argv: (P/'test-results.json').write_text(json.dumps(report,indent=2)+'\n', encoding="utf-8")
    print(f'PASS: digest, FDE, schema, frozen static evidence; 8 Rust tests; {len(mutants)} rejected Rust mutants')
    print('No target execution or emulation; helper contracts remain opaque.')
if __name__=='__main__': main()
