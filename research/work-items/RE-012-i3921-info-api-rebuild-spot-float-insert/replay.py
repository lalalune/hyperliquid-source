#!/usr/bin/env python3
"""Fresh offline builds and complete-body comparison; never execute the capture."""
from pathlib import Path
import hashlib, io, json, re, shutil, struct, subprocess, sys, tempfile
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'tools'))
from fde_extents import eh_frame_records
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x2dbeb50, 0x2dbef92

def sha(data): return hashlib.sha256(data).hexdigest()
def run(args, log, **kw):
    with log.open('w') as f:
        subprocess.run(args, cwd=ROOT, stdout=f, stderr=subprocess.STDOUT, check=True, **kw)

def extract(folder, expected):
    found = []
    for path in folder.glob('driver.values.*.rcgu.o'):
        elf = ELFFile(io.BytesIO(path.read_bytes()))
        symtab = elf.get_section_by_name('.symtab')
        for sym in symtab.iter_symbols():
            if 'L1Map' not in sym.name or '6insert17' not in sym.name or sym['st_size'] != END-START:
                continue
            index = sym['st_shndx']; begin = sym['st_value']
            data = elf.get_section(index).data()[begin:begin+sym['st_size']]
            fields = []
            for section in elf.iter_sections():
                if isinstance(section, RelocationSection) and section['sh_info'] == index:
                    symbols = elf.get_section(section['sh_link'])
                    for rel in section.iter_relocations():
                        off = rel['r_offset'] - begin
                        if 0 <= off < len(data):
                            symbol = symbols.get_symbol(rel['r_info_sym'])
                            field = {'offset': off, 'kind': rel['r_info_type'], 'addend': rel['r_addend'], 'symbol': symbol.name}
                            if off in (1006,1013):
                                payload = elf.get_section(symbol['st_shndx']).data()[symbol['st_value']:]
                                if off == 1006: assert payload == b'Out of bounds access'
                                else:
                                    assert struct.unpack_from('<II',payload,16) == (165,63)
                                    pointers=[]
                                    for rsec in elf.iter_sections():
                                        if isinstance(rsec,RelocationSection) and rsec['sh_info']==symbol['st_shndx']:
                                            for rr in rsec.iter_relocations():
                                                assert rr['r_info_type']==1 and rr['r_offset']==0 and rr['r_addend']==0
                                                target_symbol=symbols.get_symbol(rr['r_info_sym'])
                                                filename=elf.get_section(target_symbol['st_shndx']).data()[target_symbol['st_value']:]
                                                assert b'/src/node115-base/src/l1_map.rs' in filename
                                                pointers.append(filename)
                                    assert len(pointers)==1
                            fields.append(field)
            fields.sort(key=lambda r:r['offset'])
            if sha(data) == expected['source_body_sha256']:
                assert [{k:r[k] for k in ('offset','kind','addend')} for r in fields] == expected['relocations']
                found.append((data, fields, sym.name))
    assert len(found) == 1, ('expected one unchanged compiler body',len(found))
    return found[0]

def main():
    for name, digest in json.loads((HERE/'inputs.json').read_text(encoding="utf-8")).items():
        assert sha((ROOT/name).read_bytes()) == digest, name
    target = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    assert sha(target) == SHA
    elf = ELFFile(io.BytesIO(target))
    def read(addr,n):
        for segment in elf.iter_segments():
            if segment['p_type']=='PT_LOAD' and segment['p_vaddr']<=addr and addr+n<=segment['p_vaddr']+segment['p_filesz']:
                off=segment['p_offset']+addr-segment['p_vaddr'];return target[off:off+n]
        raise AssertionError(hex(addr))
    _, fdes=eh_frame_records(target); fdes={f['start']:f for f in fdes}
    assert fdes[START]['end']==END
    record=json.loads((HERE/'binding-record.json').read_text(encoding="utf-8"))
    body=read(START,END-START)
    assert sha(body)==record['target_body_sha256']
    md=Cs(CS_ARCH_X86,CS_MODE_64); instructions=list(md.disasm(body,START))
    assert sum(i.size for i in instructions)==len(body)
    starts={i.address for i in instructions}
    for i in instructions:
        if i.mnemonic.startswith('j') and i.op_str.startswith('0x'):
            dest=int(i.op_str,16)
            if START<=dest<END:assert dest in starts
    # Actual direct caller and the floating-point division immediately upstream.
    assert fdes[0x296a390]['end']==0x296cf96
    assert read(0x296c1de,4)==bytes.fromhex('f20f5ec2')
    assert read(0x296c1f2,5)==b'\xe8'+struct.pack('<i',START-0x296c1f7)
    relative={r['r_offset']:r['r_addend'] for sec in elf.iter_sections() if isinstance(sec,RelocationSection) for r in sec.iter_relocations() if r['r_info_type']==8}
    helpers=[]
    for binding in record['bindings']:
        dst=binding['destination']
        if 'target_hash' in binding:
            assert fdes[dst]['end']==dst+binding['target_size']
            assert sha(read(dst,binding['target_size']))==binding['target_hash']
            helpers.append({'address':hex(dst),'bytes':binding['target_size'],'sha256':binding['target_hash'],'prior_helper_raw_equal':binding['source_hash']==binding['target_hash']})
        if 'resolved' in binding:assert relative[dst]==binding['resolved']
        if 'literal' in binding:assert read(dst,len(binding['literal']))==binding['literal'].encode()
        if 'location' in binding:
            ptr=relative[dst]; length,line,column=struct.unpack('<QII',read(dst+8,16))
            assert read(ptr,length).decode()==binding['location'][0]
            assert (line,column)==tuple(binding['location'][1:])
    # Resolve the unwind PLT import through its GOT slot and dynamic symbol.
    for b in record['bindings']:
        if b.get('import')=='_Unwind_Resume':
            dst=b['destination']; raw=read(dst,6);assert raw[:2]==b'\xff\x25'
            slot=dst+6+struct.unpack('<i',raw[2:])[0]
            names=[]
            for sec in elf.iter_sections():
                if isinstance(sec,RelocationSection):
                    syms=elf.get_section(sec['sh_link'])
                    for rel in sec.iter_relocations():
                        if rel['r_offset']==slot:names.append(syms.get_symbol(rel['r_info_sym']).name)
            assert names==['_Unwind_Resume']
    (ROOT/'work').mkdir(exist_ok=True)
    out=Path(tempfile.mkdtemp(prefix='spot-insert-',dir=ROOT/'work'))
    harness=out/'harness';harness.mkdir()
    original=ROOT/'research/work-items/RE-001-node115-foundation-map-helpers'
    for name in ['Cargo.toml','roots.rs','main.rs']:
        text=(original/name).read_text(encoding="utf-8")
        if name=='Cargo.toml':text=text.replace('../../../src/',str(ROOT/'src')+'/')
        if name=='roots.rs':text=re.sub(r'#\[path = "([^"]+)"\]',lambda m:'#[path = "'+str((original/m[1]).resolve())+'"]',text)
        (harness/name).write_text(text, encoding="utf-8")
    shutil.copyfile(HERE/'build.lock',harness/'Cargo.lock')
    import os
    env=dict(os.environ,CARGO_TARGET_DIR=str(out/'dependencies'),CARGO_BUILD_JOBS='2')
    run(['cargo','+1.95.0','rustc','-j2','--bin','map-probe','--manifest-path',str(harness/'Cargo.toml'),'--release','--offline','--locked','--','--emit=obj,link','-C','save-temps'],out/'dependencies.log',env=env)
    # Execute only independently authored map tests, never either captured ELF.
    deps=out/'dependencies/release/deps'
    rlibs=list(deps.glob('libnode115_base-*.rlib')); assert len(rlibs)==1
    run(['rustc','+1.95.0','--edition=2021','--test','-C','opt-level=2',
         '-C','overflow-checks=yes','-L','dependency='+str(deps),'--extern',
         'node115_base='+str(rlibs[0]),str(ROOT/'src/node115-base/tests/map_search.rs'),
         '-o',str(out/'map-search-tests')],out/'test-build.log',env=env)
    run([str(out/'map-search-tests')],out/'tests.log',env=env)
    results=[]
    for suffix in ['a','b']:
        folder=out/suffix
        run(['bash',str(ROOT/'research/work-items/RE-001-node115-foundation-map-float/build.sh'),str(out/'dependencies/release/deps'),str(folder)],out/f'build-{suffix}.log',env=env)
        source, fields, symbol=extract(folder,record)
        # Rebuild the six direct dependencies too; retain their known differences.
        wanted={b['source_hash'] for b in record['bindings'] if 'source_hash' in b}
        observed=set()
        for obj in folder.glob('driver.*.rcgu.o'):
            objelf=ELFFile(io.BytesIO(obj.read_bytes()))
            for sym in objelf.get_section_by_name('.symtab').iter_symbols():
                if sym['st_info']['type']=='STT_FUNC' and isinstance(sym['st_shndx'],int):
                    data=objelf.get_section(sym['st_shndx']).data()[sym['st_value']:sym['st_value']+sym['st_size']]
                    observed.add(sha(data))
        assert wanted <= observed, ('missing rebuilt dependency',wanted-observed)
        linked=bytearray(source)
        assert len(fields)==len(record['bindings'])==13
        for field,binding in zip(fields,record['bindings'],strict=True):
            assert field['offset']==binding['offset'] and field['kind']==binding['kind']
            if 'symbol' in binding:
                canonical=lambda name:re.sub(r'17h[0-9a-f]+E(?:\.llvm\.[0-9]+)?$', '17hHASH', name)
                assert canonical(field['symbol'])==canonical(binding['symbol'])
            if 'import' in binding: assert field['symbol']==binding['import']
            off=field['offset'];struct.pack_into('<i',linked,off,binding['destination']+field['addend']-(START+off))
        assert linked==body
        for i in range(len(linked)):
            bad=linked.copy();bad[i]^=1;assert bad!=body
        for field in fields:
            bad=linked.copy();off=field['offset'];struct.pack_into('<i',bad,off,struct.unpack_from('<i',bad,off)[0]+1);assert bad!=body
        assert linked!=read(START-1,len(linked)) and linked!=read(START+1,len(linked))
        (folder/'placed.bin').write_bytes(linked)
        results.append({'source_sha256':sha(source),'placed_sha256':sha(linked),'bytes':len(linked),'equal_after_relocation_placement':True,'unlinked_equal_bytes':sum(a==b for a,b in zip(source,body,strict=True)),'symbol':symbol,'relocations':fields})
    assert results[0]==results[1]
    versions={'rustc':subprocess.check_output(['rustc','+1.95.0','-vV'],text=True).strip(),
              'python':sys.version.split()[0],
              'binutils':subprocess.check_output(['ld','--version'],text=True).splitlines()[0]}
    import capstone, elftools
    versions.update(capstone=capstone.__version__,pyelftools=elftools.__version__)
    report={'tools':versions,'target':SHA,'start':hex(START),'end':hex(END),'builds':results,'helper_validation':helpers,'byte_controls':1090,'relocation_controls':13,'boundary_controls':2,'masks':[]}
    (out/'comparison.json').write_text(json.dumps(report,indent=2)+'\n', encoding="utf-8")
    lines=['Target SHA256 '+SHA, 'Coordinates: unrebased ELF virtual addresses; PT_LOAD maps file offsets.', 'FDE '+json.dumps(fdes[START],sort_keys=True), 'body_sha256 '+sha(body)]
    offsets={b['offset'] for b in record['bindings']}
    for i in instructions:
        if any(i.address-START <= o < i.address-START+i.size for o in offsets) or i.mnemonic.startswith('j') or i.mnemonic=='ret':
            lines.append(f'{i.address:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip())
    lines.append('Caller FDE '+json.dumps(fdes[0x296a390],sort_keys=True))
    for i in md.disasm(read(0x296a390,0x296cf96-0x296a390),0x296a390):
        if 0x296c1c5 <= i.address <= 0x296c1f7:
            lines.append(f'{i.address:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip())
    (out/'observations.txt').write_text('\n'.join(lines)+'\n', encoding="utf-8")
    print('PASS: two fresh source builds; 1090/1090 equal bytes after relocation placement; 13 ELF relocations; 1105 negative controls')
    print('Results:',out.relative_to(ROOT))

if __name__=='__main__':main()
