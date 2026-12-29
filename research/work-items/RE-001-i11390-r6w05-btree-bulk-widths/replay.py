#!/usr/bin/env python3
"""MIT. Offline ELF/FDE and operand replay; never executes a target or probe."""
import hashlib, io, json, pathlib, subprocess, sys
import capstone, elftools
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE
P = pathlib.Path(__file__).resolve().parent
ROOT = P.parents[2]
TARGET = ROOT/'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
ADDRESSES = [0x1cfc450,0x1d3caf0,0x4cccd80,0x4d12930]
SIZE = 3539
h = lambda b: hashlib.sha256(b).hexdigest()
def require(v, msg):
    if not v: raise ValueError(msg)
def get(elf, va, size):
    for s in elf.iter_segments():
        if s['p_type']=='PT_LOAD' and s['p_vaddr']<=va and va+size<=s['p_vaddr']+s['p_filesz']:
            return s.data()[va-s['p_vaddr']:va-s['p_vaddr']+size]
    raise ValueError('unmapped range')
def decode(raw, va):
    cs=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);cs.detail=True
    ins=list(cs.disasm(raw,va))
    require(sum(i.size for i in ins)==len(raw),'incomplete decode')
    return ins
def normalize(raw, va):
    out=bytearray(raw); fields=[];calls=[]
    for i in decode(raw,va):
        off=i.address-va
        if i.mnemonic=='call': calls.append({'offset':off,'operand':i.op_str})
        for op in i.operands:
            field=None
            if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP:
                field=(i.disp_offset,i.disp_size,i.address+i.size+op.mem.disp,'rip-memory')
            elif op.type==X86_OP_IMM and (i.group(capstone.CS_GRP_CALL) or i.group(capstone.CS_GRP_JUMP)) and not va<=op.imm<va+len(raw):
                field=(i.imm_offset,i.imm_size,op.imm,'external-control')
            if field:
                pos,n,dst,kind=field
                require(n==4,'unexpected reference width')
                out[off+pos:off+pos+n]=bytes(n)
                fields.append({'offset':off+pos,'size':n,'kind':kind,'target':hex(dst)})
    return bytes(out),fields,calls
# Exact instruction anchors cover two independent writes, occupancy, allocation,
# edge metadata, and right-border balancing. The widths are decoded operands.
ANCHORS=[0x1cfc53f,0x1cfc5f2,0x1cfc72f,0x1cfc738,0x1cfc7bd,0x1cfc959,0x1cfc9b0,0x1cfc9c3,0x1cfc9cc,0x1cfc9d5,0x1cfc9d8,
         0x1cfca12,0x1cfca30,0x1cfca5b,0x1cfcabb,0x1cfcba1,0x1cfcbc8,
         0x1cfcc0a,0x1cfcc15,0x1cfcc1d,0x1cfcd7c,0x1cfcdcc,0x1cfcdd3,
         0x1cfcdec,0x1cfcdfa,0x1cfce08,0x1cfd05b,0x1cfd062,0x1cfd069]
def widths(raw):
    d={i.address:i for i in decode(raw,ADDRESSES[0])}
    shifts=[d[a].operands[1].imm for a in [0x1cfc9b0,0x1cfc9d5,0x1cfcba1,0x1cfcbc8]]
    require(shifts==[5,6,5,6],'width shifts')
    require(d[0x1cfc9cc].operands[0].mem.disp==0x2c0,'key base')
    require(d[0x1cfc9d8].operands[0].mem.disp==0,'value base')
    require(d[0x1cfc959].operands[1].imm==11,'capacity')
    for addr, operand, value in [(0x1cfca5b,1,0x490),(0x1cfcabb,1,0x430),
                                  (0x1cfcd7c,1,5)]:
        require(d[addr].operands[operand].imm==value,'allocation/balance constant')
    for addr,operand,value in [(0x1cfca30,1,0x420),(0x1cfcc1d,0,0x428),
                               (0x1cfcc0a,0,0x438),(0x1cfc951,1,0x42a),
                               (0x1cfd05b,1,0x430)]:
        require(d[addr].operands[operand].mem.disp==value,'node field')
    return {'key_stride' :2**shifts[0],'value_stride':2**shifts[1],'capacity':11,
            'key_base':704,'value_base':0,'parent':1056,'parent_index':1064,
            'length':1066,'leaf_allocation':1072,'edges':1072,'internal_allocation':1168}
def main():
    data=TARGET.read_bytes();require(h(data)==SHA,'target digest')
    elf=ELFFile(io.BytesIO(data))
    fdes={e['initial_location']:e['address_range'] for e in elf.get_dwarf_info().EH_CFI_entries() if isinstance(e,FDE)}
    raw=get(elf,ADDRESSES[0],SIZE);layout=widths(raw)
    rows=[];base_norm=None
    for va in ADDRESSES:
        require(fdes.get(va)==SIZE,'FDE boundary')
        b=get(elf,va,SIZE);norm,fields,calls=normalize(b,va)
        if base_norm is None:base_norm=norm
        rows.append({'start':hex(va),'end':hex(va+SIZE),'fde_length':SIZE,'sha256':h(b),
                     'raw_equal_bytes_to_first':sum(a==c for a,c in zip(raw,b)),
                     'normalized_equal_bytes_to_first':sum(a==c for a,c in zip(base_norm,norm)),
                     'normalized_sha256':h(norm),'fields':fields,'calls':calls})
    control=[]
    for addr in [0x1cfc9b0,0x1cfc9d5,0x1cfcba1,0x1cfcbc8]:
        b=bytearray(raw);i=next(x for x in decode(raw,ADDRESSES[0]) if x.address==addr)
        b[addr-ADDRESSES[0]+i.imm_offset]^=1
        try:widths(b)
        except ValueError:control.append({'mutation_va':hex(addr),'rejected':True})
        else:raise ValueError('width corruption accepted')
    try:decode(raw[:-1],ADDRESSES[0])
    except ValueError:control.append({'mutation':'truncate final ud2','rejected':True})
    else:raise ValueError('truncation accepted')
    outdir=ROOT/'work/r6w05';outdir.mkdir(parents=True,exist_ok=True)
    subprocess.run(['rustc','--crate-name','width_probe','--crate-type','lib','--edition=2021','--emit=obj',
                    '-C','opt-level=3','-C','overflow-checks=yes','-C','codegen-units=1',
                    str(P.relative_to(ROOT)/'probe.rs'),'-o','work/r6w05/probe.o'],cwd=ROOT,check=True)
    obj=ELFFile(open(outdir/'probe.o','rb'))
    probes=[]
    for sym in obj.get_section_by_name('.symtab').iter_symbols():
        if sym['st_info']['type']=='STT_FUNC' and sym['st_size'] and 'width_probe' in sym.name:
            sec=obj.get_section(sym['st_shndx']); b=sec.data()[sym['st_value']:sym['st_value']+sym['st_size']]
            name=subprocess.check_output(['c++filt',sym.name],text=True).strip()
            if any('::'+x+'::' in name for x in ['collect','insert','split']):
                probes.append({'symbol':name,'length':len(b),'sha256':h(b),
                               'target_length':SIZE,'extent_equal':len(b)==SIZE,
                               'raw_equal':b==raw})
    require(len(probes)==15,'probe grid')
    links=[]
    for r in rows[1:]:
        changes=[]
        require([(f['offset'],f['size'],f['kind']) for f in r['fields']]==
                [(f['offset'],f['size'],f['kind']) for f in rows[0]['fields']], 'mask shape')
        for a,b in zip(rows[0]['fields'],r['fields']):
            if a['target']==b['target']:continue
            x,y=int(a['target'],16),int(b['target'],16)
            entry={'offset':a['offset'],'kind':a['kind'],'first':a['target'],'other':b['target']}
            if x in fdes and y in fdes:
                xb,yb=get(elf,x,fdes[x]),get(elf,y,fdes[y])
                xn,xf,_=normalize(xb,x);yn,yf,_=normalize(yb,y)
                entry.update(first_fde_length=len(xb),other_fde_length=len(yb),
                             first_sha256=h(xb),other_sha256=h(yb),raw_equal=xb==yb,
                             normalized_equal=xn==yn,first_fields=xf,other_fields=yf)
            changes.append(entry)
        links.append({'sibling':r['start'],'changed_referents':changes})
    records={'target_sha256':SHA,'one_level_reference_comparison':links,'coordinate_system':'ELF virtual address',
             'layout_observations':layout,'siblings':rows,'probes':sorted(probes,key=lambda x:x['symbol']),
             'negative_controls':control,
             'tools':{'python':sys.version.split()[0],'capstone':capstone.__version__,'pyelftools':elftools.__version__,
                      'rustc':subprocess.check_output(['rustc','-Vv'],text=True).strip(),
                      'objdump':subprocess.check_output(['objdump','--version'],text=True).splitlines()[0]}}
    anchors='\n'.join(f'{i.address:#x}\t{i.bytes.hex()}\t{i.mnemonic} {i.op_str}' for i in decode(raw,ADDRESSES[0]) if i.address in ANCHORS)+'\n'
    for name,content in [('measurements.json',json.dumps(records,indent=2,sort_keys=True)+'\n'),('operands.tsv',anchors)]:
        if '--write' in sys.argv:(P/name).write_text(content, encoding="utf-8")
        else:require((P/name).read_text(encoding="utf-8")==content,'replay differs: '+name)
    print(json.dumps({'target_sha256':SHA,'layout':layout,'siblings':[{k:r[k] for k in ['start','raw_equal_bytes_to_first','normalized_equal_bytes_to_first']} for r in rows],
                      'probes':len(probes),'equal_extent_probes':sum(r['extent_equal'] for r in probes),'negative_controls':len(control)},indent=2))
if __name__=='__main__':main()
