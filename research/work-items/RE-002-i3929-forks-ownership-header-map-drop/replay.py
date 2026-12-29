#!/usr/bin/env python3
"""MIT. Fresh offline compiler comparison; no ELF execution or emulation."""
import hashlib, io, json, struct, subprocess, sys, tempfile
import elftools
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, __version__ as capstone_version
from elftools.elf.elffile import ELFFile
P=Path(__file__).resolve().parent
ROOT=P.parents[2]
sys.path.insert(0,str(ROOT/'tools'))
from x86_115 import Image
SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
V=Path('research/work-items/RE-015-node115-info-api-identity-batch-10/harness/vendor')
SOURCES={'bytes':(V/'bytes-1.10.1','src/lib.rs','2018'), 'fnv':(V/'fnv-1.0.7','lib.rs','2015'), 'itoa':(Path('src/node-runtime/vendor/itoa-1.0.19'),'src/lib.rs','2021'), 'http':(V/'http-0.2.12','src/lib.rs','2018')}
TARGETS={'drop_map':(0x14d56d0,318),'entries':(0x153dd50,180),'bucket':(0x15398f0,102),'extra':(0x14d3d50,205)}
def require(v,m):
    if not v:raise ValueError(m)
def sha(b):return hashlib.sha256(b).hexdigest()
def read(im,a,n):
    off=im.offset(a);require(im.offset(a+n-1)==off+n-1,'mapped extent');return im.blob[off:off+n]
def dis(b,a):
    xs=list(Cs(CS_ARCH_X86,CS_MODE_64).disasm(b,a));require(sum(i.size for i in xs)==len(b),'complete decoding');return xs
def label(s):
    if s=='drop_map':return s
    if 'entries_drop' in s:return 'entries'
    if '..Bucket' in s:return 'bucket'
    if '..Extra' in s:return 'extra'
    if 'panic_in_cleanup' in s:return 'panic_in_cleanup'
    return s

def build(d,negative=False):
    d.mkdir()
    for name,(path,entry,edition) in SOURCES.items():
        cmd=['rustc','--cap-lints=allow','--edition='+edition,'--crate-name',name,'--crate-type=rlib','-Copt-level=3','-Coverflow-checks=yes','--cfg','feature="std"',str(ROOT/path/entry),'-o',str(d/f'lib{name}.rlib'),'-Ldependency='+str(d)]
        if name=='http':
            for dep in ('bytes','fnv','itoa'):cmd+=['--extern',dep+'='+str(d/f'lib{dep}.rlib')]
        r=subprocess.run(cmd,capture_output=True,text=True);(d/(name+'.log')).write_text(r.stdout+r.stderr, encoding="utf-8");require(r.returncode==0,r.stderr)
    cmd=['rustc','--edition=2021','--crate-name','map','--crate-type=cdylib','-Copt-level=3','-Coverflow-checks=yes','-Cllvm-args=--inline-threshold=300','-Cllvm-args=--tail-dup-size=0','-Clto=thin','-Csave-temps','--extern','http='+str(d/'libhttp.rlib'),'-Ldependency='+str(d),str(P/'model.rs'),'-o',str(d/'probe.so')]
    if negative:cmd+=['--cfg','negative']
    r=subprocess.run(cmd,capture_output=True,text=True);(d/'model.log').write_text(r.stdout+r.stderr, encoding="utf-8");require(r.returncode==0,r.stderr)
    objects=list(d.glob('probe.map*.o'));require(len(objects)==1,'single post-LTO model object')
    elf=ELFFile(io.BytesIO(objects[0].read_bytes()));ss=elf.get_section_by_name('.symtab');out={}
    for s in ss.iter_symbols():
        name=label(s.name)
        if name not in TARGETS or not s['st_size']:continue
        idx,st,n=s['st_shndx'],s['st_value'],s['st_size'];rels=[]
        for sec in elf.iter_sections():
            if sec['sh_type']!='SHT_RELA' or sec['sh_info']!=idx:continue
            for r in sec.iter_relocations():
                off=r['r_offset']-st
                if not 0<=off<n:continue
                ts=ss.get_symbol(r['r_info_sym']);sn=ts.name
                if not sn:
                    hits=[z.name for z in ss.iter_symbols() if z['st_shndx']==ts['st_shndx'] and z['st_value']==ts['st_value'] and z['st_size'] and z['st_info']['type']=='STT_FUNC']
                    require(len(hits)==1,'local relocation symbol');sn=hits[0]
                require(r['r_info_type'] in (4,9) and r['r_addend']==-4,'code relocation kind')
                rels.append(dict(offset=off,width=4,kind=r['r_info_type'],addend=-4,target=label(sn)))
        out[name]=dict(body_hex=elf.get_section(idx).data()[st:st+n].hex(),relocations=rels)
    require(set(out)==set(TARGETS),'four complete bodies')
    return out

def compare(row,b):
    src=bytes.fromhex(row['body_hex']);mask={i for r in row['relocations'] for i in range(r['offset'],r['offset']+4)}
    if len(src)!=len(b):return dict(accepted=False,source_length=len(src),target_length=len(b))
    dif=[i for i,(x,y) in enumerate(zip(src,b)) if x!=y]
    return dict(accepted=all(i in mask for i in dif),length=len(b),raw_equal=len(b)-len(dif),unmasked=len(b)-len(mask),raw_differences=dif,unmasked_differences=[i for i in dif if i not in mask])

def edges(im,row,b,a):
    out=[]
    for r in row['relocations']:
        dest=a+r['offset']+4+struct.unpack_from('<i',b,r['offset'])[0];name=r['target'];slot=None
        if r['kind']==9:
            slot=dest;dest=im.relative()[slot]
        expected={**{k:v[0] for k,v in TARGETS.items()},'_Unwind_Resume':0x63f0a50,'sdallocx':im.relative()[0x64df4a0],'panic_in_cleanup':im.relative()[0x64df4c0]}[name]
        require(dest==expected,'callee binding '+name)
        row=dict(offset=r['offset'],source_symbol=name,got_slot=hex(slot) if slot else None,target=hex(dest))
        if name=='_Unwind_Resume':
            stub=read(im,dest,16);require(stub[:2]==b'\xff\x25','PLT indirect jump')
            got=dest+6+struct.unpack_from('<i',stub,2)[0];elf=ELFFile(io.BytesIO(im.blob));names=[]
            for sec in elf.iter_sections():
                if sec['sh_type']!='SHT_RELA':continue
                for rr in sec.iter_relocations():
                    if rr['r_offset']==got:names.append(elf.get_section(sec['sh_link']).get_symbol(rr['r_info_sym']).name)
            require(names==['_Unwind_Resume'],'named PLT relocation')
            row.update(plt_hex=stub.hex(),external_symbol=names[0],got=hex(got),target_fde=None)
        else:
            bounds=im.exact_fde(dest);row.update(target_fde=[hex(v) for v in bounds],target_sha256=sha(read(im,dest,bounds[1]-dest)))
        out.append(row)
    return out

def rejected(fn):
    try:fn()
    except (ValueError,KeyError):return True
    return False

def main():
    version=subprocess.check_output(['rustc','--version'],text=True).strip();require(version=='rustc 1.95.0 (59807616e 2026-04-14)','compiler pin')
    blob=(ROOT/'artifacts/node/115/hl-node').read_bytes();require(sha(blob)==SHA,'target SHA');im=Image(blob)
    require(json.loads((ROOT/'research/catalogue/seed-candidates.json').read_text(encoding="utf-8"))['binary_sha256']==SHA,'seed digest')
    work=ROOT/'work/worker47-round8';work.mkdir(parents=True,exist_ok=True);tmp=Path(tempfile.mkdtemp(prefix='replay-',dir=work))
    pos=build(tmp/'a');again=build(tmp/'b');neg=build(tmp/'negative',True);require(pos==again,'fresh object determinism')
    report=dict(target_sha256=SHA,rustc=version,capstone=capstone_version,pyelftools=elftools.__version__,model_sha256=sha((P/'model.rs').read_bytes()),two_builds_equal=True,compiler=pos,negative=neg,functions=[],sources={})
    for name,(path,entry,edition) in SOURCES.items():
        files=sorted(p for p in (ROOT/path).rglob('*') if p.is_file() and (p.suffix=='.rs' or p.name.startswith('LICENSE') or p.name=='Cargo.toml'))
        manifest=''.join(f'{sha(p.read_bytes())}  {p.relative_to(ROOT/path)}\n' for p in files)
        report['sources'][name]=dict(path=str(path),edition=edition,file_count=len(files),source_tree_sha256=sha(manifest.encode()),entry_sha256=sha((ROOT/path/entry).read_bytes()))
    mutations=masked=0
    for name,(a,n) in TARGETS.items():
        require(im.exact_fde(a)==(a,a+n),'FDE bounds '+name);b=read(im,a,n);comp=compare(pos[name],b);require(comp['accepted'],'full positive '+name)
        refs=edges(im,pos[name],b,a)
        mask={i for r in pos[name]['relocations'] for i in range(r['offset'],r['offset']+4)}
        for i in range(n):
            bad=bytearray(b);bad[i]^=1
            if i in mask:
                require(rejected(lambda:edges(im,pos[name],bad,a)),'masked corruption');masked+=1
            else:require(not compare(pos[name],bad)['accepted'],'code corruption');mutations+=1
        require(not compare(pos[name],b[:-1])['accepted'] and not compare(pos[name],b+b'\0')['accepted'],'extent controls')
        report['functions'].append(dict(name=name,start=hex(a),end=hex(a+n),file_offset=hex(im.offset(a)),body_sha256=sha(b),body_hex=b.hex(),positive=comp,negative=compare(neg[name],b),edges=refs,disassembly=[f'{i.address:#x}: {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip() for i in dis(b,a)]))
    require(not report['functions'][0]['negative']['accepted'],'16-bit index negative')
    # Decode from the original caller FDE, never from a guessed instruction boundary.
    a,e=im.exact_fde(0x14cfa80);caller=read(im,a,e-a);ins={i.address:i for i in dis(caller,a)}
    require((a,e)==(0x14cfa80,0x14d00dc),'caller FDE bounds')
    # Validate every local direct branch target against the decoded instruction map.
    cfg=[]
    for i in ins.values():
        if i.mnemonic.startswith('j') and i.op_str.startswith('0x'):
            dest=int(i.op_str,16)
            require(dest in ins,'caller local branch boundary')
            cfg.append([hex(i.address),hex(dest)])
    call=ins[0x14cfc93];require(call.bytes[0]==0xe8 and call.address+5+struct.unpack('<i',call.bytes[1:])[0]==0x14d56d0,'direct caller edge')
    witness=ins[0x14d001d];require(witness.bytes[:3]==b'\x48\x8d\x15','Location instruction');loc=witness.address+witness.size+struct.unpack('<i',witness.bytes[-4:])[0]
    path,line,col=im.location(loc,im.relative());require(path=='z_forks/hyper-fork/src/proto/h1/dispatch.rs' and (line,col)==(619,29),'fork witness')
    report['caller']=dict(branches=cfg,start=hex(a),end=hex(e),sha256=sha(caller),call=f'{call.address:#x}: {call.bytes.hex()} {call.mnemonic} {call.op_str}',location_instruction=f'{witness.address:#x}: {witness.bytes.hex()} {witness.mnemonic} {witness.op_str}',location_va=hex(loc),path=path,line=line,column=col)
    report['controls']=dict(unmasked_mutations_rejected=mutations,relocation_mutations_rejected=masked,extent_controls=8)
    report['static_boundaries']=[dict(index_count=n,index_bytes=4*n,negative_bytes=2*n,bucket_bytes=104*n,extra_bytes=72*n) for n in (0,1,2,32768)]
    output=json.dumps(report,sort_keys=True,indent=2)+'\n';(tmp/'observations.json').write_text(output, encoding="utf-8")
    if (P/'observations.json').exists():require(output==(P/'observations.json').read_text(encoding="utf-8"),'committed observations replay')
    print(output,end='')
if __name__=='__main__':main()
