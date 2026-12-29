#!/usr/bin/env python3
"""Offline dex-registry field-writer unwind replay; MIT; never executes target."""
import contextlib, shutil, copy, hashlib, importlib.util, json, os, struct, subprocess, sys, tempfile
from pathlib import Path
sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WI = ROOT / 'research/work-items'
PRIOR = WI / 'RE-007-node115-dex-registry-identity-batch-2'
def load(name, path):
    s = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(s); s.loader.exec_module(m); return m
u = load('dex_unwind', WI / 'RE-007-node115-dex-registry-cgu-unwind-identity/verify.py')
b = load('dex_fields', PRIOR / 'verify.py')
STARTS = [0x2ce6f90, 0x44f8ed0, 0x56746c0, 0x2cea920, 0x44fbf10, 0x2ce96a0, 0x44f7950, 0x5676d60]
def sha(x): return hashlib.sha256(x).hexdigest()
def run(cmd, cwd=ROOT):
    subprocess.run(list(map(str,cmd)), cwd=cwd, check=True, env=dict(os.environ,CARGO_BUILD_JOBS='2',CARGO_NET_OFFLINE='true'))
def build(out, source):
    run(['cargo','+1.95.0','build','--release','--offline','--locked','-j2','--manifest-path','src/dex-registry/Cargo.toml','--target-dir',out], source)
    cmd=['rustc','+1.95.0','--edition=2021','-O','-C','overflow-checks=yes','-C','relocation-model=pie','-C','codegen-units=16','--extern',f'dex_registry={out}/release/libdex_registry.rlib','-L',f'dependency={out}/release/deps']
    result={}
    for unit,names in [('field',['field','limit']),('caps',['asset'])]:
        run(cmd+[unit+'.rs','--emit=obj','--out-dir',out], PRIOR)
        for objpath in sorted(out.glob(unit+'*.o')):
            obj=u.ElfObject(objpath.read_bytes())
            for symbol,kind,idx,value,size in obj.syms:
                for name in names:
                    if kind==2 and f'{len(unit)}{unit}{len(name)}{name}17h' in symbol:
                        assert name not in result and value==0
                        body=obj.section(idx); assert size==len(body)
                        rels=[dict(offset=o,type=k,addend=a) for o,k,a,s in sorted(obj.rel.get(idx,[]))]
                        result[name]=(obj,idx,symbol,body,rels,objpath.name)
    assert set(result)=={'field','limit','asset'}
    return result

def raw_frame(obj,idx):
    eh=next(i for i in range(len(obj.sh)) if obj.section_name(i)=='.eh_frame')
    data=obj.section(eh)
    hits=[r[0]-8 for r in obj.rel[eh] if obj.syms[r[3]][2]==idx and r[1]==2]
    assert len(hits)==1
    pos=hits[0]; end=pos+4+struct.unpack_from('<I',data,pos)[0]
    cp=pos+4-struct.unpack_from('<I',data,pos+4)[0]
    return pos,data[pos:end],cp

def normalized_fde(raw):
    # DWARF32 FDE: preserve length, range, augmentation and all CFA bytes.
    # Only CIE back-reference [4,8) and PC-relative initial_location [8,12).
    return raw[:4] + bytes(8) + raw[12:]

def validate(row):
    assert row['target_range']==row['compiled_range']
    assert row['target_cie']==row['compiled_cie']
    assert row['target_program']==row['compiled_program']
    assert row['augmentation']=='zR'
    assert row['target_lsda'] is None and row['compiled_lsda'] is None
    assert normalized_fde(bytes.fromhex(row['target_fde_raw']))==normalized_fde(bytes.fromhex(row['compiled_fde_raw']))

def controls(row,body,target,rels,start):
    count=0
    for field in ['target_range','target_cie','target_program','target_fde_raw']:
        bad=copy.deepcopy(row)
        if field=='target_range': bad[field]+=1
        else:
            raw=bytearray.fromhex(bad[field]); raw[-1]^=1; bad[field]=raw.hex()
        try: validate(bad)
        except AssertionError: count+=1
        else: raise AssertionError('missed unwind corruption '+field)
    for index in [0]+[r['offset'] for r in rels]:
        bad=bytearray(target); bad[index]^=1
        try: b.compare(start,start+len(target),body,bad,rels)
        except ValueError: count+=1
        else: raise AssertionError('missed body/reference corruption')
    return count

def execute(source):
    tgt=u.Target((ROOT/u.TARGET_REL).read_bytes())
    rows=[]
    registry=json.loads((ROOT/'research/byte-windows.json').read_text(encoding="utf-8"))
    windows=registry['windows'][:]
    for shard in registry['shards']:
        windows.extend(json.loads((ROOT/shard).read_text(encoding="utf-8"))['windows'])
    def number(x): return int(x,0) if isinstance(x,str) else x
    registered={number(w['start']):w for w in windows if w['component']=='dex-registry'}
    with tempfile.TemporaryDirectory(prefix='.build-',dir=HERE) as tmp:
        built=build(Path(tmp)/'one',source)
        for start in STARTS:
            name,size,refs=b.SPEC[start]
            obj,idx,symbol,body,rels,objname=built[name]
            target=tgt.body(start,size)
            f=tgt.record(start); cf=u.extract_frame(obj,idx)
            stats=b.compare(start,start+f['range'],body,target,rels)
            pos,raw,cp=raw_frame(obj,idx)
            eh=tgt.secs['.eh_frame']; off=eh['offset']+f['fde_va']-eh['address']
            rawt=tgt.data[off:off+4+struct.unpack_from('<I',tgt.data,off)[0]]
            row=dict(start=hex(start),end=hex(start+size),symbol=symbol,object=objname,object_sha256=sha(obj.data),section=obj.section_name(idx),section_index=idx,
                     target_body_sha256=sha(target),compiled_body_sha256=sha(body),body_comparison=stats,body_relocations=rels,destinations=list(map(hex,refs)),
                     target_fde_va=hex(f['fde_va']),target_fde_file_offset=off,compiled_fde_section_offset=pos,compiled_cie_section_offset=cp,
                     target_fde_raw=rawt.hex(),compiled_fde_raw=raw.hex(),target_cie=f['cie'].hex(),compiled_cie=cf['cie'],
                     target_program=f['program'].hex(),compiled_program=cf['program'],target_lsda=None if f['lsda'] is None else f['lsda'].hex(),compiled_lsda=cf['lsda'],
                     target_range=f['range'],compiled_range=cf['fde_range'],augmentation=f['aug'],last_in_object=cf['last_in_object'])
            row['window_id']=registered[start]['id']
            assert registered[start]['target_body_sha256']==sha(target)
            assert number(registered[start]['end'])==start+size
            row['target_cie_va']=hex(tgt.fdes[start]['cie'])
            row['target_cie_file_offset']=eh['offset']+tgt.fdes[start]['cie']-eh['address']
            row['compiled_fde_file_offset']=next(obj.sh[i][4] for i in range(len(obj.sh)) if obj.section_name(i)=='.eh_frame')+pos
            row['fde_raw_difference_offsets']=[i for i,(a,c) in enumerate(zip(rawt,raw)) if a!=c]
            row['fde_raw_equal']=rawt==raw
            row['fde_normalization']={'masked_ranges':[[4,8],[8,12]],'equal':normalized_fde(rawt)==normalized_fde(raw)}
            row['eh_frame_hdr_fde_va']=hex(tgt.table[start])
            row['fde_initial_location_relocation']=[dict(offset=o-pos,type=k,addend=a,symbol=obj.syms[si][0],section=obj.section_name(obj.syms[si][2])) for i in range(len(obj.sh)) if obj.section_name(i)=='.eh_frame' for o,k,a,si in obj.rel[i] if o==pos+8]
            assert len(row['fde_initial_location_relocation'])==1
            validate(row)
            row['negative_controls_rejected']=controls(row,body,target,rels,start)
            rows.append(row)
    return dict(target_sha256=u.TARGET_SHA256,rows=rows,summary=dict(windows=len(rows),code_bytes=sum(r['target_range'] for r in rows),fde_bytes=sum(len(bytes.fromhex(r['target_fde_raw'])) for r in rows),cfa_program_bytes=sum(len(bytes.fromhex(r['target_program'])) for r in rows),raw_equal_fdes=sum(r['fde_raw_equal'] for r in rows),normalized_equal_fdes=sum(r['fde_normalization']['equal'] for r in rows),negative_controls_rejected=sum(r['negative_controls_rejected'] for r in rows)))
@contextlib.contextmanager
def pinned_source():
    # Cargo hashes the path of path dependencies into symbol names.
    # Refuse to reuse or overwrite any existing directory.
    source = Path('/tmp/node115-w37-1adeb7f9141e8f00')
    source.mkdir(mode=0o700)
    try:
        yield source
    finally:
        shutil.rmtree(source)

if __name__=='__main__':
    pins=HERE/'inputs.json'
    baseline = '1adeb7f9141e8f00ffc700769619bc631a1c700f'
    with pinned_source() as source:
        with subprocess.Popen(['git','archive',baseline,'src'],cwd=ROOT,stdout=subprocess.PIPE) as git:
            subprocess.run(['tar','-xf','-','-C',source],stdin=git.stdout,check=True)
            if git.wait():
                raise RuntimeError('cannot archive pinned Rust sources')
        for path,digest in json.loads(pins.read_text(encoding="utf-8")).items():
            base = source if path.startswith('src/') else ROOT
            assert sha((base/path).read_bytes())==digest, 'changed input '+path
        result=execute(source)
    path=HERE/'measurements.json'
    if '--write' in sys.argv: path.write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
    else: assert json.loads(path.read_text(encoding="utf-8"))==result
    for r in result['rows']:
        print(r['start'],r['augmentation'],'range',r['target_range']==r['compiled_range'],'program',r['target_program']==r['compiled_program'],'lsda',r['target_lsda']==r['compiled_lsda'])

    print(json.dumps(result['summary'],sort_keys=True))
