#!/usr/bin/env python3
"""MIT. Compile licensed descriptor declarations; static ELF comparisons only."""
import hashlib, io, json, re, struct, subprocess, sys, tempfile, platform, bisect
import elftools
from pathlib import Path
from elftools.elf.elffile import ELFFile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
TARGET_SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
REF = '8d937f7e7fdb51b859b17a612e625be1f04f3457'
PRIOR = 'research/work-items/RE-002-i3929-elf-ownership-jemalloc-ctl/observations.json'
VENDOR = Path('src/node115-risk-spot-keyed-refresh/vendor/tikv-jemalloc-sys-0.6.1+5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7/jemalloc')
LINK = Path('research/work-items/RE-002-node115-jemalloc-source-link/linked-comparison.json')
sha = lambda b: hashlib.sha256(b).hexdigest()
def gitread(path):
    return subprocess.check_output(['git','show',REF+':'+str(path)])
inputs = {}
def source(path):
    b=(ROOT/path).read_bytes()
    assert b==gitread(path), ('main input drift',str(path))
    inputs[str(path)] = sha(b)
    return b.decode()
ctl=source(VENDOR/'src/ctl.c')
hdr=source(VENDOR/'include/jemalloc/internal/ctl.h')
mutex=source(VENDOR/'include/jemalloc/internal/mutex_prof.h')
source(VENDOR/'COPYING')
# Copy only upstream data declarations/prototypes, never inferred target code.
# Opaque pointee types suffice: this translation unit contains no handler bodies.
types=hdr[hdr.index('typedef struct ctl_node_s'):hdr.index('typedef struct ctl_arena_stats_s')]
macros='\n'.join(re.search(r'#define '+n+r'\b[^\n]*(?:\n[^\n]*)*?\n\n',mutex).group(0)
                  for n in ['MUTEX_PROF_GLOBAL_MUTEXES','MUTEX_PROF_ARENA_MUTEXES'])
data=ctl[ctl.index('#define CTL_PROTO(n)'):ctl.index('#undef INDEX')+len('#undef INDEX')]
unit='#include <stdbool.h>\n#include <stddef.h>\ntypedef struct tsd_s tsd_t;\ntypedef struct tsdn_s tsdn_t;\n'+types+macros+data+'\n'
raw=(ROOT/'artifacts/node/115/hl-node').read_bytes();assert sha(raw)==TARGET_SHA
elf=ELFFile(io.BytesIO(raw));sections=list(elf.iter_sections())
def read(a,n):
    for s in sections:
        if s['sh_addr']<=a and a+n<=s['sh_addr']+s['sh_size'] and s['sh_type']!='SHT_NOBITS':
            return raw[s['sh_offset']+a-s['sh_addr']:s['sh_offset']+a-s['sh_addr']+n]
    raise AssertionError(('unmapped',hex(a),n))
rel={r['r_offset']:r['r_addend'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type']==8}
rel_slots=sorted(rel)
prior_raw=gitread(PRIOR); prior=json.loads(prior_raw);assert prior['target_sha256']==TARGET_SHA
inputs[REF+':'+PRIOR]=sha(prior_raw)
link=json.loads(source(LINK))
function_names={}
function_fields={}
for r in link['records']:
    assert sha(read(r['start'],r['end']-r['start']))==r['sha256']
    for b in r['builds']:
        if b['unit']=='ctl.pic.o':
            function_names[b['symbol']]=r['start']
            function_fields[b['symbol']]=b['fields']
# These are inherited text witnesses, not fresh source-built text comparisons.
bridges={int(r['descriptor'],16):r for r in prior['indexed']}
flags=['gcc','-std=c11','-O0','-fPIC','-fdata-sections','-fno-merge-constants','-c']
with tempfile.TemporaryDirectory(prefix='.replay-',dir=HERE) as tmp:
    tmp=Path(tmp)
    objects=[];diagnostics=[]
    for name in ['first.o','second.o']:
        build=tmp/name.removesuffix('.o');build.mkdir()
        (build/'descriptors.c').write_text(unit, encoding="utf-8")
        result=subprocess.run(flags+['descriptors.c','-o','descriptors.o'],cwd=build,check=True,capture_output=True)
        diagnostics.append(result.stderr)
        objects.append((build/'descriptors.o').read_bytes())
    assert diagnostics[0]==diagnostics[1]
    assert objects[0]==objects[1], 'two object builds differ'
    obj=ELFFile(io.BytesIO(objects[0])); symtab=obj.get_section_by_name('.symtab')
    symbols={s.name:s for s in symtab.iter_symbols() if s['st_info']['type']=='STT_OBJECT' and s.name.endswith('_node')}
    reloc={}
    for s in obj.iter_sections():
        if s['sh_type']=='SHT_RELA':
            for r in s.iter_relocations():
                assert r['r_info_type']==1, ('unexpected relocation',s.name)
                sy=symtab.get_symbol(r['r_info_sym'])
                reloc[s['sh_info'],r['r_offset']]=(sy,r['r_addend'])
    def dest(sec,off):
        sy,add=reloc[sec,off];return sy['st_shndx'],sy['st_value']+add,sy.name
    def source_name(sec,off):
        si,pos,_=dest(sec,off);return obj.get_section(si).data()[pos:].split(b'\0')[0]
    positions={};visited=set();edges=[];callbacks=[];rows=[]
    def walk(name,va):
        s=symbols[name];si=s['st_shndx'];off=s['st_value'];size=s['st_size']
        if name in positions:
            assert positions[name]==va;return
        positions[name]=va
        b=obj.get_section(si).data()[off:off+size];target=read(va,size)
        source_offsets={o-off for se,o in reloc if se==si and off<=o<off+size}
        target_offsets={a-va for a in rel_slots[bisect.bisect_left(rel_slots,va):bisect.bisect_left(rel_slots,va+size)]}
        assert source_offsets==target_offsets, ('relocation slot coverage',name)
        assert b==target, ('raw section mismatch',name,hex(va))
        indexed=size==16 and b[0]==0
        stride=16 if indexed else 40
        assert size%stride==0
        for i in range(size//stride):
            o=off+i*stride;a=va+i*stride
            if indexed:
                _,_,callback=dest(si,o+8)
                callbacks.append((callback,rel[a+8]))
                assert function_names[callback]==rel[a+8], ('indexed callback binding',callback)
                assert a in bridges and int(bridges[a]['callback'],16)==rel[a+8]
                returned='super_'+callback.removesuffix('_index')+'_node'
                returned_va=int(bridges[a]['returned_node'],16)
                assert any(f[2]=='.data.rel.ro.local.'+returned and f[3]==returned_va for f in function_fields[callback]), ('prior source return witness',returned)
                walk(returned,returned_va)
            else:
                assert b[i*stride]==1
                n=struct.unpack_from('<Q',b,i*stride+16)[0]
                assert source_name(si,o+8)==read(rel[a+8],128).split(b'\0')[0]
                if n:
                    child_sec,child_off,_=dest(si,o+24)
                    owners=[k for k,v in symbols.items() if v['st_shndx']==child_sec and v['st_value']==child_off]
                    assert len(owners)==1
                    child=owners[0];t=rel[a+24]
                    child_size=symbols[child]['st_size'];child_stride=16 if child in [k for k,v in symbols.items() if v['st_size']==16] else 40
                    assert child_size==n*child_stride
                    edges.append({'slot':hex(a+24),'target':hex(t),'owner':name,'owner_offset':i*stride+24,'child_owner':child,'count':n,'source_relocation':{'type':'R_X86_64_64','section_offset':o+24,'destination_section':obj.get_section(child_sec).name,'destination_offset':child_off}})
                    walk(child,t)
                else:
                    _,_,callback=dest(si,o+32);callbacks.append((callback,rel[a+32]))
                    assert function_names[callback]==rel[a+32], ('leaf callback binding',callback)
        rows.append({'owner':name,'source_section':obj.get_section(si).name,'va':hex(va),'size':size,'raw_equal_bytes':size,'sha256':sha(b),'source_relocations':sum(1 for k in reloc if k[0]==si and off<=k[1]<off+size)})
    def verify_graph():
        positions.clear();edges.clear();callbacks.clear();rows.clear()
        walk('super_root_node',0x64da4c0)
    verify_graph()
    assert len(positions)==len(symbols), ('unreached source descriptors',set(symbols)-set(positions))
    expected={int(e['slot'],16):e for e in prior['edges']}
    assert len(edges)==69 and {int(e['slot'],16) for e in edges}==set(expected)
    for e in edges:
        old=expected[int(e['slot'],16)]
        assert e['target']==old['target'] and e['count']==old['count']
        a=int(old['node'],16);assert read(a,40).hex()==old['node_bytes']
        rr=old['relocation'];assert raw[int(rr['file_offset'],16):int(rr['file_offset'],16)+24].hex()==rr['bytes']
        e['path']=old['path']
    assert not any(a['va']!=b['va'] and int(a['va'],16)<int(b['va'],16)+b['size'] and int(b['va'],16)<int(a['va'],16)+a['size'] for a in rows for b in rows), 'overlapping windows'
    missing=[(n,hex(a)) for n,a in callbacks if function_names.get(n)!=a]
    # All raw bytes are compared including zero pointer storage; relocations are
    # checked separately. No target bytes are used to generate the object.
    counts={'rr04_slots':len(edges),'unowned_rr04_slots':0,'objects':len(rows),'raw_equal_bytes':sum(r['size'] for r in rows),'callback_bindings':len(callbacks),'callbacks_with_prior_text_witness':len(callbacks)-len(missing),'missing_callback_witnesses':missing}
    counts['relocation_slots']=sum(r['source_relocations'] for r in rows)
    counts['zero_pointer_storage_bytes']=counts['relocation_slots']*8
    counts['nonpointer_raw_equal_bytes']=counts['raw_equal_bytes']-counts['zero_pointer_storage_bytes']
    controls=[]
    def reject(label,fn):
        try:fn()
        except (AssertionError,KeyError,UnicodeError):controls.append(label);return
        raise AssertionError('accepted mutation: '+label)
    # Every object must detect a scalar/tag flip, including 16-byte descriptors.
    positive_rows=list(rows);positive_edges=list(edges)
    for row in positive_rows:
        va=int(row['va'],16);sec=next(s for s in sections if s['sh_addr']<=va<s['sh_addr']+s['sh_size'])
        offset=sec['sh_offset']+va-sec['sh_addr']
        saved=raw;bad=bytearray(raw);bad[offset]^=1;raw=bytes(bad)
        reject('raw-byte:'+row['owner'],verify_graph);raw=saved
    for edge in positive_edges:
        slot=int(edge['slot'],16);saved=rel[slot];rel[slot]+=8
        reject('child-relocation:'+edge['slot'],verify_graph);rel[slot]=saved
    slot=0x64ddf58;saved=rel[slot];rel[slot]+=1
    reject('indexed-callback-interior',verify_graph);rel[slot]=saved
    # Last object extent and complete set are positive boundary controls.
    verify_graph()
    for e in edges:e['path']=expected[int(e['slot'],16)]['path']
    out={'target_sha256':TARGET_SHA,'reference_commit':REF,'inputs':inputs,'translation_unit_sha256':sha(unit.encode()),'object_sha256':sha(objects[0]),'compiler':subprocess.check_output(['gcc','--version'],text=True).splitlines()[0],'compile_options':flags[1:],'python':platform.python_version(),'pyelftools':elftools.__version__,'negative_controls':controls,'compiler_diagnostics':{'sha256':sha(diagnostics[0]),'warning_count':diagnostics[0].count(b'warning:'),'reason':'static callback declarations deliberately have no function bodies in this data-only translation unit'},'metrics':counts,'objects':sorted(rows,key=lambda r:int(r['va'],16)),'edges':sorted(edges,key=lambda r:int(r['slot'],16))}
    if '--write' in sys.argv:
        (HERE/'measurements.json').write_text(json.dumps(out,indent=2)+'\n', encoding="utf-8")
        evidence=[]
        for row in sorted(rows,key=lambda r:int(r['va'],16)):
            va=int(row['va'],16)
            evidence.append(row['owner']+' '+row['va']+' '+str(row['size'])+' '+read(va,min(40,row['size'])).hex())
        (HERE/'raw-heads.txt').write_text('\n'.join(evidence)+'\n', encoding="utf-8")
        (HERE/'compiler-diagnostics.txt').write_text('First 8 diagnostic lines; complete stderr hash/count in measurements.json.\n'+'\n'.join(diagnostics[0].decode().splitlines()[:8])+'\n', encoding="utf-8")
    else:assert out==json.loads((HERE/'measurements.json').read_text(encoding="utf-8")), 'measurement drift'
    print(json.dumps(dict(counts,negative_controls_rejected=len(controls),status='PASS'),indent=2))
