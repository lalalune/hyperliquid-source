#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Offline TLS candidate audit. Never executes target or modifies other packets."""
import bisect, hashlib, io, json, pathlib, re, struct, subprocess, sys
import capstone, elftools
from elftools.elf.elffile import ELFFile
HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
def sha(b): return hashlib.sha256(b).hexdigest()
pins = {}
def read(p):
    b = (ROOT / p).read_bytes(); pins[p] = sha(b); return b
node = read('artifacts/node/115/hl-node')
assert sha(node) == TARGET, 'wrong target'
elf = ELFFile(io.BytesIO(node))
def offset(va, size):
    for s in elf.iter_segments():
        if s['p_type'] == 'PT_LOAD' and s['p_vaddr'] <= va and va+size <= s['p_vaddr']+s['p_filesz']:
            return va-s['p_vaddr']+s['p_offset']
    raise AssertionError(('unmapped',hex(va),size))
def body(va,size):
    o=offset(va,size); return node[o:o+size]
frames={}
for line in subprocess.check_output(['readelf','--debug-dump=frames','artifacts/node/115/hl-node'],cwd=ROOT,text=True).splitlines():
    m=re.search(r'FDE .*pc=([0-9a-f]+)\.\.([0-9a-f]+)',line)
    if m: frames[int(m[1],16)]=int(m[2],16)
inputs=[('RE-002-node115-thinlto-wave2-census','census.json',None),
        ('RE-002-node115-zforks-thinlto-byte-matches','records.json',None),
        ('RE-002-node115-rust-vendor-wave5-census','census.json',None),
        ('RE-002-i3929-harness-same-extent-census','census.json',[714]),
        ('RE-002-i3929-harness-same-extent-wave2','census.json',[33,84])]
cs=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
rows=[]; raw=[]
for name,filename,indices in inputs:
    root='research/work-items/'+name+'/'
    records=json.loads(read(root+filename))['records']; blob=read(root+'bodies.bin')
    for i,r in enumerate(records):
        if indices is not None:
            if i not in indices: continue
        elif r.get('crate') not in ('native-tls','tokio-native-tls'): continue
        a,b=r['start'],r['end']; n=b-a
        assert frames[a]==b,'FDE extent'
        target=body(a,n); src=blob[r['source_offset']:r['source_offset']+n]
        assert sha(target)==r['target_body_sha256'] and sha(src)==r['source_body_sha256']
        mask=set()
        for rel in r['relocations']:
            o,w=rel['offset'],rel['width']; assert 0<=o<o+w<=n
            assert not mask.intersection(range(o,o+w)); mask.update(range(o,o+w))
        mismatch=[j for j in range(n) if j not in mask and src[j]!=target[j]]
        # Reject a one-bit change in an unmasked byte of every qualified body.
        control=None
        if not mismatch:
            j=next(j for j in range(n) if j not in mask)
            changed=bytearray(src); changed[j]^=1
            assert any(changed[k]!=target[k] for k in range(n) if k not in mask)
            control={'offset':j,'rejected':True}
        row={'input':root+filename,'index':i,'crate':r['crate'],
             'candidate_versions':r.get('candidate_versions',r.get('crate_versions')),
             'symbol':r.get('symbol',r.get('source_symbol')),'start':hex(a),'end':hex(b),
             'length':n,'source_offset':r['source_offset'],'target_sha256':sha(target),'source_sha256':sha(src),
             'raw_equal_bytes':sum(x==y for x,y in zip(src,target)), 'masked_bytes':len(mask),
             'unmasked_bytes':n-len(mask),'residual_offsets':mismatch,'qualified':not mismatch,
             'relocations':r['relocations'],'control':control}
        rows.append(row)
        if mismatch:
            raw.append('\n'+hex(a)+' '+row['symbol'])
            for label,code in [('target',target),('candidate',src)]:
                raw.append(label)
                for ins in cs.disasm(code,a):
                    if any(ins.address-a<=j<ins.address-a+ins.size for j in mismatch):
                        raw.append(f'{ins.address:#x}: {ins.bytes.hex()} {ins.mnemonic} {ins.op_str}')
# Recover compiler Location records from actual dynamic relocations, not path presence alone.
locations=[]
for rel in elf.get_section_by_name('.rela.dyn').iter_relocations():
    if rel['r_info_type']!=8: continue
    va=rel['r_addend']
    for crate in ['native-tls','tokio-native-tls']:
        prefix=('/home/ubuntu/hl/code_Mainnet/z_vendor/'+crate+'/').encode()
        try: candidate=body(va,len(prefix))
        except AssertionError: continue
        if candidate!=prefix: continue
        record=rel['r_offset']
        try: length,line,column=struct.unpack('<QII',body(record+8,16))
        except AssertionError: continue
        if not len(prefix)<length<200 or not 0<line<10000 or not 0<column<1000: continue
        path=body(va,length).decode('ascii')
        if not path.endswith('.rs'): continue
        locations.append({'crate':crate,'location_va':hex(record),'path_va':hex(va),'path':path,'line':line,'column':column,'raw':body(record,24).hex()})
# Focused RIP-relative LEA xrefs, validated by decoding their containing FDE.
loc_by_va={int(x['location_va'],16):x for x in locations}
starts=sorted(frames); text=elf.get_section_by_name('.text'); code=text.data()
xrefs=[]
for m in re.finditer(rb'[\x48-\x4f]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]',code):
    pos=m.start()
    if pos+7>len(code): continue
    va=text['sh_addr']+pos; dest=va+7+struct.unpack_from('<i',code,pos+3)[0]
    if dest not in loc_by_va: continue
    k=bisect.bisect_right(starts,va)-1
    if k<0: continue
    start=starts[k]; end=frames[start]
    if not va<end: continue
    ins=next((ins for ins in cs.disasm(body(start,end-start),start) if ins.address==va),None)
    assert ins is not None and ins.size==7 and ins.mnemonic=='lea'
    xrefs.append({'location_va':hex(dest),'instruction_va':hex(va),'fde_start':hex(start),'fde_end':hex(end),
                  'bytes':ins.bytes.hex(),'instruction':ins.mnemonic+' '+ins.op_str})
report={'target_sha256':TARGET,'scope':'selected retained compiler bodies, no new compilation; relocation operands masked only',
        'tools':{'python':sys.version.split()[0],'pyelftools':elftools.__version__,'capstone':capstone.__version__,
                 'readelf':subprocess.check_output(['readelf','--version'],text=True).splitlines()[0]},
        'pins':pins,'records':rows,'locations':locations,'location_lea_xrefs':xrefs,
        'version_status':{'native-tls':'0.2.14 is a compatible candidate for selected bodies, exact version unresolved',
                          'tokio-native-tls':'0.3.1 is a compatible candidate for selected bodies, exact version unresolved'},
        'summary':{'bodies':len(rows),'qualified':sum(r['qualified'] for r in rows),'raw_equal':sum(r['raw_equal_bytes']==r['length'] for r in rows),
                   'unmatched':sum(not r['qualified'] for r in rows),'location_records':len(locations)}}
outputs={'measurements.json':json.dumps(report,indent=2)+'\n','residuals.txt':'\n'.join(raw)+'\n'}
for name,content in outputs.items():
    if '--write' in sys.argv: (HERE/name).write_text(content)
    else: assert (HERE/name).read_text()==content, 'changed '+name
print(json.dumps(report['summary'],sort_keys=True), flush=True)
for r in rows:
    print(r['crate'],r['candidate_versions'],r['start'],r['length'],r['raw_equal_bytes'],r['masked_bytes'],len(r['residual_offsets']), flush=True)
print('locations',[(x['crate'],x['line'],x['column']) for x in locations], flush=True)
