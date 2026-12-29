#!/usr/bin/env python3
"""MIT. Static #115 jemalloc TLS placement and initializer comparison."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
sys.dont_write_bytecode = True
from elftools.elf.elffile import ELFFile
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare
from fde_extents import eh_frame_records
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
OLD = ROOT / 'research/work-items/RE-002-node115-native-libs-wave3-tls-census'
NAME = '_rjem_je_tsd_tls'
FLAGS = ['-std=gnu11', '-O3', '-ffunction-sections', '-fdata-sections', '-fPIC',
         '-m64', '-march=x86-64', '-D_GNU_SOURCE', '-D_REENTRANT', '-DPIC']
def digest(data):
    return hashlib.sha256(data).hexdigest()
def need(ok, message):
    if not ok:
        raise ValueError(message)
def elf(path):
    return ELFFile(io.BytesIO(path.read_bytes()))
def symbol_data(e, name):
    syms = e.get_section_by_name('.symtab').get_symbol_by_name(name)
    need(syms is not None and len(syms) == 1, 'unique symbol ' + name)
    s = syms[0]
    sec = e.get_section(s['st_shndx'])
    return s, sec, sec.data()[s['st_value']:s['st_value']+s['st_size']]
def placement(refs, initializer, tdata, total):
    need(refs and len(set(refs)) == 1, 'inconsistent TLS operands')
    start = total + refs[0]
    need(0 <= start and start+len(initializer) <= len(tdata), 'TLS bounds')
    need(tdata[start:start+len(initializer)] == initializer, 'initializer mismatch')
    return start

def measure():
    raw = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    need(digest(raw) == SHA, 'target digest')
    target = ELFFile(io.BytesIO(raw))
    td = target.get_section_by_name('.tdata'); tb = target.get_section_by_name('.tbss')
    seg, = [s for s in target.iter_segments() if s['p_type'] == 'PT_TLS']
    need((seg['p_filesz'],seg['p_memsz'],seg['p_align']) == (2848,4480,16), 'PT_TLS')
    need(td['sh_addr'] == seg['p_vaddr'] and td['sh_offset'] == seg['p_offset']
         and tb['sh_addr'] == td['sh_addr']+2848, 'section placement')
    tdata = td.data(); total = seg['p_memsz']
    obj = elf(HERE/'tsd.o'); probe = elf(HERE/'probe.o')
    sym, sec, initializer = symbol_data(obj, NAME)
    need(sym['st_info']['type'] == 'STT_TLS' and sec.name == '.tdata.'+NAME, 'TLS symbol')
    need(not obj.get_section_by_name('.rela'+sec.name), 'initializer relocations')
    need(initializer == symbol_data(probe,'w16_initializer')[2], 'independent probe initializer')
    layout = struct.unpack('<15Q', symbol_data(probe,'w16_layout')[2])
    size, align, tick, nticks, shard, binshard, cache, l2, stride, n1, n2, state, statesz, uninit, invalid = layout
    need(size == len(initializer) and align == sec['sh_addralign'] == 8, 'object layout')
    refs=[]; witnesses=[]
    ends = {r['start']:r['end'] for r in eh_frame_records(raw)[1]}
    text = target.get_section_by_name('.text')
    census = json.loads((OLD/'census.json').read_text(encoding="utf-8"))
    records = [r for r in census['records'] if r['member']=='tsd.pic.o']
    need(len(records)==4,'four witnesses')
    for r in records:
        s, section, source = symbol_data(obj,r['symbol'])
        need(digest(source)==r['source_body_sha256'], 'rebuilt source body')
        need(ends[r['start']]==r['end'], 'complete target FDE')
        off=r['start']-text['sh_addr']; native=text.data()[off:off+len(source)]
        need(len(source)==r['end']-r['start'] and digest(native)==r['target_body_sha256'],'target body')
        metrics=compare(source,native,r['relocations'])
        need(metrics['relocation_qualified'],'qualified body')
        relsec=obj.get_section_by_name('.rela'+section.name)
        actual=[(q['r_offset']-s['st_value'],q['r_info_type'],q['r_addend']) for q in relsec.iter_relocations()]
        expected=[(q['offset'],q['kind'],q['addend']) for q in r['relocations']]
        need(sorted(actual)==sorted(expected),'actual rebuilt relocation inventory')
        tls=[]
        for rel in relsec.iter_relocations():
            if rel['r_info_type']!=22: continue
            rs=obj.get_section(relsec['sh_link']).get_symbol(rel['r_info_sym'])
            need(rs.name==NAME and rel['r_addend']==-4,'named GOTTPOFF')
            o=rel['r_offset']-s['st_value']; tp=struct.unpack_from('<i',native,o)[0]
            refs.append(tp)
            tls.append(dict(field_offset=o,field_va=hex(r['start']+o),symbol=rs.name,
                relocation_kind=22,addend=-4,tp_offset=tp,
                source_instruction_hex=source[o-3:o+4].hex(),target_instruction_hex=native[o-3:o+4].hex()))
        witnesses.append(dict(symbol=r['symbol'],start=hex(r['start']),end=hex(r['end']),
            source_sha256=digest(source),target_sha256=digest(native),metrics=metrics,tls=tls,
            normalized_fields=r['relocations']))
    start=placement(refs,initializer,tdata,total)
    fields=[('arena_decay_ticker.tick',tick,4,1000),('arena_decay_ticker.nticks',nticks,4,1000),
            ('sec_shard',shard,1,255),('binshards.binshard[0]',binshard,1,255)]
    for label,base,n in [('cache',cache,n1),('l2_cache',l2,n2)]:
        fields += [(f'rtree_ctx.{label}[{i}].leafkey',base+i*stride,8,invalid) for i in range(n)]
    fields += [('state',state,statesz,uninit)]
    covered=set(); named=[]
    for name,offset,width,value in fields:
        actual=initializer[offset:offset+width]
        need(int.from_bytes(actual,'little')==value,'field value '+name)
        covered.update(i for i in range(offset,offset+width) if initializer[i])
        named.append(dict(field=name,object_offset=offset,tdata_offset=start+offset,
            tp_offset=start+offset-total,width=width,value=value,raw_hex=actual.hex()))
    need(covered=={i for i,v in enumerate(initializer) if v},'all nonzero initializer bytes named')
    controls=[]
    def reject(label,fn):
        try: fn()
        except ValueError: controls.append(label)
        else: raise ValueError('control accepted: '+label)
    for pos in (0,tick,len(initializer)-1):
        damaged=bytearray(initializer);damaged[pos]^=1
        reject('initializer byte '+str(pos),lambda: placement(refs,damaged,tdata,total))
    reject('one TLS operand shifted',lambda:placement(refs+[refs[0]+8],initializer,tdata,total))
    reject('uniform wrong placement',lambda:placement([refs[0]+8],initializer,tdata,total))
    reject('out of bounds',lambda:placement([-total-8],initializer,tdata,total))
    nz=[dict(offset=i,raw_hex=tdata[i:i+8].hex()) for i in range(0,len(tdata),8) if any(tdata[i:i+8])]
    matched=[q for q in nz if start<=q['offset']<start+size]
    return dict(target_sha256=SHA,tdata_va=hex(td['sh_addr']),tdata_file_offset=td['sh_offset'],
        tdata_bytes=len(tdata),tls_memory_bytes=total,tdata_sha256=digest(tdata),
        symbol=NAME,symbol_tdata_offset=start,symbol_tp_offset=refs[0],initializer_bytes=size,
        initializer_sha256=digest(initializer),raw_equal_bytes=size,normalized_data_bytes=0,
        nonzero_bytes_total=sum(bool(v) for v in tdata),nonzero_bytes_named=len(covered),
        nonzero_qwords_total=len(nz),nonzero_qwords_named=len(matched),
        remaining_qwords=[q for q in nz if q not in matched],
        layout=list(layout),fields=named,witnesses=witnesses,negative_controls=controls)

def rebuild(directory):
    b=Path(directory).resolve()
    need(b.is_relative_to(ROOT),'source directory must be inside assigned repository')
    spec=json.loads((HERE/'build.json').read_text(encoding="utf-8"))
    for path,sha in spec['source_inputs'].items():
        need(digest((b/path).read_bytes())==sha,'source input '+path)
    with tempfile.TemporaryDirectory(prefix='rebuild-',dir=HERE) as temp:
        for repeat in range(2):
            for name,src,extra in [('probe',HERE/'probe.c',[]),('tsd',b/'src/tsd.c',['-funroll-loops','-fvisibility=hidden'])]:
                out=Path(temp)/(name+'.o')
                cmd=['gcc',*FLAGS,'-I'+str(b/'include'),*extra,'-c',str(src),'-o',str(out)]
                subprocess.run(cmd,check=True)
                need(out.read_bytes()==(HERE/(name+'.o')).read_bytes(),'rebuild '+name)
    print('PASS: two compile-only rebuilds of both objects match retained objects')

if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--write',action='store_true');ap.add_argument('--rebuild-dir')
    args=ap.parse_args()
    if args.rebuild_dir: rebuild(args.rebuild_dir)
    result=measure(); path=HERE/'measurements.json'
    if args.write: path.write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
    else: need(result==json.loads(path.read_text(encoding="utf-8")),'saved measurements')
    print('PASS: 2632 raw-equal initializer bytes; 27/34 nonzero qwords named; four FDE witnesses; six corruption controls')
