#!/usr/bin/env python3
"""MIT. Fresh offline source/data comparison; never executes captured code."""
import hashlib, io, json, os, shutil, struct, subprocess, sys, tempfile
from pathlib import Path
import capstone
from elftools.elf.elffile import ELFFile
P = Path(__file__).resolve().parent
ROOT = P.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import elf_index, fde_extents
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
ABI = ROOT/'research/work-items/RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs'
DESCS = [0x641ccb0, 0x644b120, 0x64622f0, 0x648f540, 0x6497718, 0x64b0270]
OWNERS = [0x17b2160, 0x2f3e1b0, 0x478e610]
HOSTS = [0x1a8b7e0, 0x3204ab0, 0x4af2d60]
def need(v, msg):
    if not v: raise ValueError(msg)
def sha(b): return hashlib.sha256(b).hexdigest()
class Obj:
    def __init__(self, path):
        self.e = ELFFile(io.BytesIO(path.read_bytes()))
        self.syms = self.e.get_section_by_name('.symtab')
    def rels(self, index):
        out = []
        for sec in self.e.iter_sections():
            if sec['sh_type'] == 'SHT_RELA' and sec['sh_info'] == index:
                for r in sec.iter_relocations():
                    out.append((r['r_offset'], r['r_info_type'], r['r_addend'], self.syms.get_symbol(r['r_info_sym'])))
        return sorted(out, key=lambda r:r[0])
def build(out):
    source = out/'source'; (source/'src').mkdir(parents=True)
    manifest = (P/'Cargo.toml').read_text(encoding="utf-8").replace('../../../src/', str(ROOT/'src')+'/')
    (source/'Cargo.toml').write_text(manifest, encoding="utf-8")
    shutil.copyfile(P/'Cargo.lock', source/'Cargo.lock')
    shutil.copyfile(P/'probe.rs', source/'src/main.rs')
    need(sha(ABI.read_bytes()) == 'bb2477df70b87ab336ac26e8416d008cb3d0016eaf70ae9acbff40dc80a72789', 'allocator fixture digest')
    shutil.copyfile(ABI, source/'src/jem_abi.rs')
    env = dict(os.environ, CARGO_BUILD_JOBS='2', CARGO_TARGET_DIR=str(out/'target'))
    for k in list(env):
        if k.startswith('CARGO_PROFILE_'): del env[k]
    env['RUSTFLAGS'] = f'-C save-temps --remap-path-prefix={ROOT}=/repo --remap-path-prefix={out}=/probe'
    cmd = ['cargo', '+1.95.0', '--config', 'source.crates-io.replace-with="vendored"', '--config',
           f'source.vendored.directory="{ROOT}/src/node-runtime/vendor"']
    with (out/'build.log').open('w') as log:
        for mode in ['test', 'build']:
            env['CARGO_TARGET_DIR'] = str(out / ('tests' if mode == 'test' else 'target'))
            subprocess.run(cmd+[mode, '--release', '--offline', '--locked', '--manifest-path', str(source/'Cargo.toml')],
                           env=env, stdout=log, stderr=subprocess.STDOUT, check=True)
    objects = []
    for f in sorted((out/'target/release/deps').glob('bridge_enum_probe-*.rcgu.o')):
        if f.read_bytes()[:4] == b'\x7fELF': objects.append(Obj(f))
    candidates = []
    for obj in objects:
        for s in obj.syms.iter_symbols():
            if s['st_info']['type']=='STT_FUNC' and '16deserialize_enum' in s.name:
                candidates.append((obj, s))
    # Only production objects: tests deliberately use the system allocator.
    unique = {}
    for obj,s in candidates:
        raw=obj.e.get_section(s['st_shndx']).data();unique[raw]=(obj,s)
    need(len(unique)==1, 'one complete source wrapper')
    obj, sym = next(iter(unique.values()))
    raw = obj.e.get_section(sym['st_shndx']).data()
    need(sym['st_value']==0 and sym['st_size']==len(raw)==548, 'complete 548-byte compiler function')
    rels = obj.rels(sym['st_shndx'])
    need([r[:3] for r in rels] == [(143,2,-4),(215,4,-4),(316,4,-4),(343,2,-4),(423,2,-4),
         (428,4,-4),(525,2,-4),(530,4,-4),(538,4,-4),(544,9,-4)], 'complete ELF operand list')
    descriptor = rels[0][3]
    index = descriptor['st_shndx']; data = obj.e.get_section(index).data()
    dr = obj.rels(index)
    need(descriptor['st_value']==0 and descriptor['st_size']==24,'complete compiler object symbol')
    need(len(data)==24 and len(dr)==1 and dr[0][:3]==(0,1,0), 'complete descriptor and ABS64 pointer')
    text = obj.e.get_section(dr[0][3]['st_shndx']).data()
    need(text == b'failed to fill whole buffer', 'source error text')
    need(data == struct.pack('<QQQ',0,len(text),37), 'source complete descriptor')
    table_index = rels[3][3]['st_shndx']; table = obj.e.get_section(table_index).data(); tr=obj.rels(table_index)
    need(table==bytes(24) and len(tr)==6, 'complete six-entry source switch table')
    for n,(off,kind,add,s) in enumerate(tr):
        need(off==4*n and kind==2 and s['st_shndx']==sym['st_shndx'], 'source internal switch relocation')
    return raw, data, text, [a-o for o,k,a,s in tr], [r[:3] for r in rels]
def inspect(raw, desc, text, arms, rels):
    binary=(ROOT/'artifacts/node/115/hl-node').read_bytes();need(sha(binary)==SHA, 'target digest')
    sections=elf_index.sections(binary)
    def read(a,n):
        ss=[s for s in sections if s['flags']&2 and s['type']!=8 and s['address']<=a and a+n<=s['address']+s['size']]
        need(len(ss)==1,'allocated file-backed VA extent');s=ss[0];o=s['offset']+a-s['address'];return binary[o:o+n]
    _,fs=fde_extents.eh_frame_records(binary,sections);fdes={f['start']:f for f in fs}
    elf=ELFFile(io.BytesIO(binary));dr={}
    for r in elf.get_section_by_name('.rela.dyn').iter_relocations():
        if r['r_offset'] in DESCS:
            need(r['r_offset'] not in dr,'unique descriptor relocation');dr[r['r_offset']]=r
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64);md.detail=True
    selected=[];records=[]
    for i,(owner,host) in enumerate(zip(OWNERS,HOSTS)):
        for start,expected in [(owner,602 if i==1 else 548),(host,1769)]:
            f=fdes[start];need(f['end']-start==expected,'actual FDE extent')
            instructions=list(md.disasm(read(start,expected),start))
            need(sum(x.size for x in instructions)==expected,'full linear decode')
            xrefs=[]
            for ins in instructions:
                for op in ins.operands:
                    if op.type==capstone.x86.X86_OP_MEM and op.mem.base==capstone.x86.X86_REG_RIP:
                        address=ins.address+ins.size+op.mem.disp
                        if address in DESCS:
                            xrefs.append([hex(ins.address),hex(address)])
                            selected.append(f'{ins.address:#x}\t{ins.bytes.hex()}\t{ins.mnemonic} {ins.op_str}'.rstrip())
            wanted={DESCS[2*i]} if start==host else {DESCS[2*i],DESCS[2*i+1]}
            need({int(r[1],16) for r in xrefs}==wanted, 'descriptor owner references')
            records.append(dict(start=hex(start),end=hex(f['end']),fde=hex(f['fde']),lsda=hex(f['lsda']),
                                sha256=sha(read(start,expected)),descriptor_xrefs=xrefs))
    data_records=[];controls=0
    for a in DESCS:
        r=dr[a];need(r['r_info_type']==8 and r['r_info_sym']==0,'RELATIVE pointer ownership')
        string=r['r_addend'];got=read(a,24);need(got==desc,'complete descriptor bytes')
        need(read(string,len(text))==text,'complete relocated string bytes')
        data_records.append(dict(va=hex(a),raw=got.hex(),string_va=hex(string),string_hex=text.hex(),
                                 relocation_type=8,relocation_symbol=0,extent=24))
        # Every data/string byte participates, including inactive-looking zero padding.
        for value in [got,read(string,len(text))]:
            for j in range(len(value)):
                damaged=bytearray(value);damaged[j]^=1;need(bytes(damaged)!=value,'data mutation');controls+=1
        need(read(string+1,len(text))!=text,'relocation +1 control');controls+=1
    code_records=[]
    mask={j for off,k,a in rels for j in range(off,off+4)}
    for start in [OWNERS[0],OWNERS[2]]:
        target=read(start,548);need(all(raw[j]==target[j] for j in range(548) if j not in mask),'complete nonrelocation code')
        bindings=[]
        for off,kind,add in rels:
            destination=start+off- add+struct.unpack_from('<i',target,off)[0]
            bindings.append(dict(offset=off,kind=kind,addend=add,target=hex(destination)))
        table=int(bindings[3]['target'],16);actual=read(table,24)
        expected=b''.join(struct.pack('<i',start+arm-table) for arm in arms)
        need(actual==expected,'complete compiler-predicted switch table')
        for j in range(24):
            damaged=bytearray(actual);damaged[j]^=1
            need(bytes(damaged)!=expected,'switch data corruption');controls+=1
        need(read(table+1,24)!=expected,'table boundary control');controls+=1
        by={ins.address:ins for ins in md.disasm(target,start)}
        for n,arm in enumerate(arms):
            ins=by[start+arm]
            value = '9' if n == 0 else hex(9 + (n << 8))
            need(ins.mnemonic=='mov' and ins.op_str==f'word ptr [rbx], {value}', 'variant arm value')
        for j in range(548):
            if j not in mask:
                altered=bytearray(raw);altered[j]^=1
                need(any(altered[k]!=target[k] for k in range(548) if k not in mask),'code corruption');controls+=1
        for off,k,a in rels:
            omitted = mask - set(range(off,off+4))
            need(any(raw[j]!=target[j] for j in range(548) if j not in omitted),'omitted relocation control');controls+=1
        code_records.append(dict(start=hex(start),end=hex(start+548),source_sha256=sha(raw),target_sha256=sha(target),
            source_raw_equal=sum(a==b for a,b in zip(raw,target)),nonrelocation_equal=508,
            unresolved_operand_bytes=40,observed_bindings=bindings,table_va=hex(table),table_raw=actual.hex(),arm_offsets=arms))
    return dict(target_sha256=SHA,source_descriptor_sha256=sha(desc),functions=records,data=data_records,
                wrappers=code_records,mutation_controls=controls,
                unmatched_middle=dict(start=hex(OWNERS[1]),target_extent=602,source_extent=548)), '\n'.join(selected)+'\n'
def main():
    for path, digest in json.loads((P/'inputs.json').read_text(encoding="utf-8")).items():
        need(sha((ROOT/path).read_bytes())==digest,'source input digest: '+path)
    scratch=ROOT/'work/worker31';scratch.mkdir(parents=True,exist_ok=True)
    out=Path(tempfile.mkdtemp(prefix='error-data-',dir=scratch))
    print('build log:',out/'build.log',flush=True)
    result,selected=inspect(*build(out))
    if '--record' in sys.argv:
        (P/'observations.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8");(P/'selected.tsv').write_text(selected, encoding="utf-8")
    else:
        need(result==json.loads((P/'observations.json').read_text(encoding="utf-8")),'exact observation replay')
        need(selected==(P/'selected.tsv').read_text(encoding="utf-8"),'original instruction byte replay')
    print(json.dumps(dict(result='PASS',complete_data_objects=6,descriptor_bytes=144,string_references=6,
        source_predicted_switch_tables=2,table_bytes=48,wrapper_nonrelocation_bytes=1016,
        source_tests=2,mutation_controls=result['mutation_controls'],middle_wrapper='unmatched 602 vs 548')))
if __name__=='__main__': main()
