#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Offline data-only comparison. Never executes the target or compiler output."""
from pathlib import Path
from io import BytesIO
import hashlib, json, subprocess, tempfile, struct, sys
import capstone, elftools
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
sha = lambda b: hashlib.sha256(b).hexdigest()
blob = (ROOT/'artifacts/node/115/hl-node').read_bytes()
if not (sha(blob) == SHA):
    raise AssertionError()
elf = ELFFile(BytesIO(blob))
ro = elf.get_section_by_name('.rodata')
rodata = ro.data()
def read(va, size):
    for sec in elf.iter_sections():
        if sec['sh_type'] != 'SHT_NOBITS' and sec['sh_addr'] <= va and va+size <= sec['sh_addr']+sec['sh_size']:
            return sec.data()[va-sec['sh_addr']:va-sec['sh_addr']+size]
    raise AssertionError('outside file-backed section')
cmd = ['rustc', '+1.95.0', 'constants.rs', '--crate-name=w27_numeric_constants',
       '--crate-type=lib', '--edition=2021', '--target=x86_64-unknown-linux-gnu',
       '-Copt-level=3', '-Coverflow-checks=yes', '-Ccodegen-units=1', '--emit=obj']
version = subprocess.check_output(['rustc','+1.95.0','-vV'],text=True)
if not ('59807616e1fa2540724bfbac14d7976d7e4a3860' in version):
    raise AssertionError()
objects=[]
for _ in range(2):
    with tempfile.TemporaryDirectory(prefix='.replay-',dir=HERE) as tmp:
        subprocess.run(cmd+['-o',str(Path(tmp)/'constants.o')],cwd=HERE,check=True)
        objects.append((Path(tmp)/'constants.o').read_bytes())
if not (objects[0] == objects[1]):
    raise AssertionError()
obj = ELFFile(BytesIO(objects[0]))
symtab = obj.get_section_by_name('.symtab')
layouts = [('SMALL_POWERS',[0x9447a4,0x9447e4,0x94486c,0x9449cc,0x9449f4],40),
           ('SCALE_LIMITS',[0x94480c],96), ('LARGE_POWERS',[0x944898],152)]
rows=[]; data_blocks=[]
for name, addresses, size in layouts:
    symbol, = symtab.get_symbol_by_name(name)
    if not (symbol['st_size'] == size):
        raise AssertionError()
    sec = obj.get_section(symbol['st_shndx'])
    data = sec.data()[symbol['st_value']:symbol['st_value']+size]
    if not (sec['sh_flags'] & 2 and not sec['sh_flags'] & 1):
        raise AssertionError()
    if not (not any(isinstance(s,RelocationSection) and s['sh_info']==symbol['st_shndx'] and s.num_relocations() for s in obj.iter_sections())):
        raise AssertionError()
    data_blocks.append(data)
    for va in addresses:
        if not (ro['sh_addr'] <= va < va+size <= ro['sh_addr']+ro['sh_size']):
            raise AssertionError()
        actual=read(va,size)
        if not (actual == data):
            raise AssertionError()
        try: actual.decode('utf8'); invalid_utf8=False
        except UnicodeDecodeError: invalid_utf8=True
        if not (invalid_utf8):
            raise AssertionError()
        if not (read(va-1,size)!=data and read(va+1,size)!=data):
            raise AssertionError()
        if not (actual != data[:-1]):
            raise AssertionError()
        for i in range(size):
            changed=bytearray(data);changed[i]^=1
            if not (actual!=changed):
                raise AssertionError()
        rows.append(dict(symbol=name,start=hex(va),end=hex(va+size),file_offset=hex(ro['sh_offset']+va-ro['sh_addr']),
                         bytes=size,raw_equal_bytes=size,sha256=sha(data),hex=data.hex(),non_utf8=True,
                         one_bit_corruptions_rejected=size,shift_controls=[-1,1]))
# No loader relocation rewrites any compared target data byte.
target_relocations=[]
for section in elf.iter_sections():
    if isinstance(section,RelocationSection):
        for relocation in section.iter_relocations():
            pos=relocation['r_offset']
            if any(int(r['start'],16)<=pos<int(r['end'],16) for r in rows):
                target_relocations.append(hex(pos))
if not (not target_relocations):
    raise AssertionError()
# Verify mathematical threshold meaning independently with Python integers.
limits=[]
for i in range(8):
    va=0x94480c+12*i
    q=int.from_bytes(read(va,12),'little');power=10**(i+1);maximum=(1<<96)-1
    if not (q == maximum//power):
        raise AssertionError()
    if not (q*power<=maximum<(q+1)*power):
        raise AssertionError()
    limits.append(dict(exponent=i+1,limbs=list(struct.unpack('<III',read(va,12))),
                       value=str(q),boundary_below_fits=(q-1)*power<=maximum,
                       boundary_exact_fits=q*power<=maximum,boundary_above_fits=(q+1)*power<=maximum))
# Focused static caller windows, decoded from established starts.
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
ranges=[(0x5c45050,0x5c4517b),(0x5c442f0,0x5c44899),(0x5c45180,0x5c45552),
        (0x5c45560,0x5c456b1),(0x5c457a0,0x5c45b57),(0x5c465c0,0x5c46baf),
        (0x5c46bb0,0x5c46ed3),(0x5c47020,0x5c47e09)]
# Revalidate the prior linked caller bytes, not merely its labels.
prior_dir=ROOT/'research/work-items/RE-002-node115-rust-decimal-arithmetic-link'
prior_blob=(prior_dir/'linked-code.bin').read_bytes()
prior_report=(prior_dir/'linked-comparison.json').read_bytes()
prior=json.loads(prior_report)
if not (prior['target_sha256']==SHA and sha(prior_blob)==prior['code_sha256']):
    raise AssertionError()
owners=[]
for start,end in ranges:
    row,=[r for r in prior['records'] if r['start']==start]
    if not (row['length']==end-start):
        raise AssertionError()
    original=read(start,end-start)
    rebuilt=prior_blob[row['offset']:row['offset']+row['length']]
    if not (rebuilt==original and sha(original)==row['sha256']):
        raise AssertionError()
    owners.append(dict(start=hex(start),end=hex(end),symbol=row['symbol'],sha256=sha(original)))
xrefs=[]
starts={int(r['start'],16) for r in rows}
for start,end in ranges:
    insns=list(md.disasm(read(start,end-start),start))
    if not (insns[-1].address+insns[-1].size==end):
        raise AssertionError()
    for ins in insns:
        for op in ins.operands:
            if op.type==capstone.x86.X86_OP_MEM and op.mem.base==capstone.x86.X86_REG_RIP:
                dest=ins.address+ins.size+op.mem.disp
                if dest in starts:
                    xrefs.append(dict(caller_start=hex(start),caller_end=hex(end),instruction_va=hex(ins.address),
                                      instruction_hex=ins.bytes.hex(),assembly=ins.mnemonic+' '+ins.op_str,destination=hex(dest)))
if not ([x['instruction_va'] for x in xrefs if x['destination']=='0x94480c']==['0x5c45095','0x5c4511b']):
    raise AssertionError()
report=dict(target_sha256=SHA,compiler=version,command=cmd+['-o','<temporary>/constants.o'],
            python=sys.version.split()[0],pyelftools=elftools.__version__,capstone=capstone.__version__,
            object_sha256=sha(objects[0]),two_builds_identical=True,source_sha256=sha((HERE/'constants.rs').read_bytes()),
            rows=rows,thresholds=limits,xrefs=xrefs,owners=owners,prior_report_sha256=sha(prior_report),unique_target_bytes=448,normalized_bytes=0,target_relocations=target_relocations,
            compiler_unique_data_bytes=288,new_coverage_claim=0)
if not (sum(r['bytes'] for r in rows)==448):
    raise AssertionError()
out=json.dumps(report,indent=2,sort_keys=True)+'\n'
if '--record' in sys.argv:
    (HERE/'measurements.json').write_text(out)
    (HERE/'compiler-data.bin').write_bytes(b''.join(data_blocks))
else:
    if not (json.loads((HERE/'measurements.json').read_text())==report):
        raise AssertionError()
    if not ((HERE/'compiler-data.bin').read_bytes()==b''.join(data_blocks)):
        raise AssertionError()
print('PASS: 448/448 target data bytes; 288 compiler data bytes; 8 exact 96-bit thresholds; 448 corruption controls; two identical builds; no target execution')
