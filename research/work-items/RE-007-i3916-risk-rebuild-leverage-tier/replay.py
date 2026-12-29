"""MIT. Full compiler-body comparison and static bindings; never runs hl-node."""
from pathlib import Path
import hashlib, io, json, struct, subprocess, sys, tempfile
import capstone
from elftools.elf.elffile import ELFFile
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from fde_extents import eh_frame_records
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x38b4f80, 0x38b52ff
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64); MD.detail = True

def digest(b): return hashlib.sha256(b).hexdigest()
def require(ok, msg):
    if not ok: raise AssertionError(msg)
def decode(b, va):
    ins = list(MD.disasm(b, va))
    require(sum(i.size for i in ins) == len(b), 'complete instruction decode')
    return ins

def validate(b):
    ins = {i.address: i for i in decode(b, START)}
    anchors = {
        0x38b4f84: ('mov', 'rax, qword ptr [rdi + 0x10]'),
        0x38b4fcb: ('movzx', 'ebp, byte ptr [r8 + r9 + 0x18]'),
        0x38b4fdc: ('cmp', 'esi, ebp'),
        0x38b4fde: ('jbe', '0x38b5266'),
        0x38b52a3: ('lea', 'r8, [r9 - 0x28]'),
        0x38b52a7: ('movzx', 'r10d, byte ptr [r9 - 8]'),
        0x38b52ac: ('cmp', 'esi, r10d'),
        0x38b52af: ('jbe', '0x38b52d5'),
        0x38b52d0: ('cmp', 'esi, r10d'),
        0x38b52d3: ('ja', '0x38b52b1'),
        0x38b52d5: ('add', 'r9, -0x20'),
        0x38b52e8: ('call', 'qword ptr [rip + 0x2c2a542]'),
    }
    for a, expected in anchors.items():
        require(a in ins and (ins[a].mnemonic, ins[a].op_str) == expected, f'semantic anchor {a:x}')
    jumps = []
    for i in ins.values():
        if i.group(capstone.CS_GRP_JUMP):
            require(i.operands[0].type == capstone.x86.X86_OP_IMM, 'direct CFG')
            dest = i.operands[0].imm
            require(dest in ins, 'CFG edge on a body instruction boundary')
            jumps.append([hex(i.address), i.mnemonic, hex(dest)])
    return jumps

def main():
    image = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    require(digest(image) == SHA, 'target identity')
    elf = ELFFile(io.BytesIO(image))
    def read(va, n):
        sec = next(s for s in elf.iter_sections() if s['sh_addr'] <= va and va+n <= s['sh_addr']+s['sh_size'] and s['sh_type'] != 'SHT_NOBITS')
        off = va-sec['sh_addr']; return sec.data()[off:off+n]
    fdes = {f['start']:f for f in eh_frame_records(image)[1]}
    require(fdes[START]['end'] == END, 'target complete FDE extent')
    target = read(START, END-START)
    cfg = validate(target)
    controls = []
    for address in [0x38b4f84,0x38b4fcb,0x38b4fdc,0x38b4fde,0x38b52a3,0x38b52a7,0x38b52af,0x38b52d3,0x38b52d5,0x38b52e8]:
        b = bytearray(target); b[address-START + (1 if address==0x38b4fde else 0)] ^= 1
        try: validate(bytes(b))
        except AssertionError: controls.append(hex(address))
        else: raise AssertionError('accepted mutation '+hex(address))
    rel = {r['r_offset']:r['r_addend'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type']==8}
    require(rel[0x64df830] == 0x1680c10, 'unwrap_failed GOT')
    require(rel[0x64e9500] == START and rel[0x64e94f8] == 0x38b4e20, 'caller lookup/fallback slots')
    require(fdes[0x447fe90]['end'] >= 0x447ff9a, 'caller FDE contains use')
    caller = read(0x447ff6c, 0x447ff9a-0x447ff6c)
    require(caller.hex() == '8bb424cc0100004889df4889742460ff157f9506024889c14885c07511488dbc24a8010000ff15619506024889c1', 'caller load, lookup and null fallback')
    flags = ['rustc', '+1.95.0', '--edition=2021', '--crate-type=lib', '-C', 'opt-level=3', '-C', 'overflow-checks=on', '-C', 'codegen-units=16', '--emit=obj', str(HERE.relative_to(ROOT)/'probe.rs')]
    ROOT.joinpath('work').mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT/'work', prefix='risk-leverage-') as td:
        # Rebuild the archived 882-byte mismatch at its original relative paths.
        # The current integrated module is exercised in the sibling packet.
        mirror = Path(td) / 'original'
        old_probe = mirror / HERE.relative_to(ROOT) / 'probe.rs'
        old_module = mirror / 'src/clearinghouse/src/margin_tiers.rs'
        old_probe.parent.mkdir(parents=True)
        old_module.parent.mkdir(parents=True)
        old_probe.write_bytes((HERE / 'probe.rs').read_bytes())
        old_module.write_bytes((HERE / 'baseline-margin-tiers.rs').read_bytes())
        require(digest(old_module.read_bytes()) == '6756aa4831d7d0bb1e6b24e341e86ce11ae09bde0492fe1fdb5bf59bec806b4b', 'baseline identity')
        objects = []
        for n in range(2):
            path = Path(td)/f'probe{n}.o'
            subprocess.run(flags+['-o',str(path)],cwd=mirror,check=True,capture_output=True)
            objects.append(path.read_bytes())
        require(objects[0] == objects[1], 'two fresh compiler objects identical')
        obj = ELFFile(io.BytesIO(objects[0])); syms = obj.get_section_by_name('.symtab')
        sym = next(s for s in syms.iter_symbols() if '17tier_for_leverage' in s.name)
        sec = obj.get_section(sym['st_shndx']); source = sec.data()
        require(sym['st_value']==0 and sym['st_size']==len(source), 'whole source symbol')
        pcs=[r['r_offset'] for r in obj.get_section_by_name('.rela.eh_frame').iter_relocations()
             if syms.get_symbol(r['r_info_sym'])['st_shndx']==sym['st_shndx'] and r['r_addend']==0 and r['r_info_type']==2]
        require(len(pcs)==1 and struct.unpack_from('<I',obj.get_section_by_name('.eh_frame').data(),pcs[0]+4)[0]==len(source),'whole source FDE extent')
        relocations=[]
        for r in obj.get_section_by_name('.rela'+sec.name).iter_relocations():
            s=syms.get_symbol(r['r_info_sym']); item={'offset':r['r_offset'],'type':r['r_info_type'],'addend':r['r_addend'],'symbol':s.name}
            require(r['r_info_type'] in (2,9) and r['r_addend']==-4,'only expected relocation kinds')
            if r['r_info_type']==2:
                locsec=obj.get_section(s['st_shndx']); loc=locsec.data()
                fields=struct.unpack_from('<QII',loc,8); require(fields in [(95,546,52),(95,166,35)],'compiler panic Location')
                va=0x646ebf0 if fields[1]==546 else 0x646e170
                require(struct.unpack_from('<QII',read(va,24),8)==fields,'target panic Location fields')
                lr=next(obj.get_section_by_name('.rela'+locsec.name).iter_relocations()); path_sym=syms.get_symbol(lr['r_info_sym'])
                path_data=obj.get_section(path_sym['st_shndx']).data()
                offset=path_sym['st_value']+lr['r_addend']; path=path_data[offset:offset+fields[0]]
                require(read(rel[va],fields[0])==path, 'compiler and target panic path '+repr((read(rel[va],fields[0]),path)))
                item.update(target=hex(va),location=list(fields),path=path.decode())
            else:
                require(s.name.endswith('6option13unwrap_failed'),'panic symbol')
                item.update(target_slot='0x64df830',target_function='0x1680c10',target_fde_end=hex(fdes[0x1680c10]['end']))
            relocations.append(item)
        require(len(relocations)==4,'two data + two panic relocations')
        tests=Path(td)/'tests'
        subprocess.run(['rustc','+1.95.0','--edition=2021','--test','-C','opt-level=3','-C','overflow-checks=on',str(HERE/'probe.rs'),'-o',str(tests)],cwd=ROOT,check=True,capture_output=True)
        run=subprocess.run([str(tests)],cwd=ROOT,check=True,capture_output=True,text=True)
        print(run.stdout.strip())
    require(len(source)==882 and len(target)==895,'honest unequal complete extents')
    results={'target_sha256':SHA,'target_start':hex(START),'target_end':hex(END), 'target_body_sha256':digest(target),'source_length':len(source),'source_body_sha256':digest(source),'source_file_sha256':digest((HERE/'baseline-margin-tiers.rs').read_bytes()),'comparison':'extent-mismatch; no truncation, normalization or byte-identity credit','two_builds_equal':True,'flags':flags,'relocations':relocations,'cfg_edges':cfg,'negative_controls_rejected':controls,'caller_range':['0x447ff6c','0x447ff9a'],'caller_fde':[hex(0x447fe90),hex(fdes[0x447fe90]['end'])], 'whole_functions':{'raw_equal':0,'normalized_only':0,'extent_mismatch':1,'total':1},'normalization_masks':[],'compiler':subprocess.check_output(['rustc','+1.95.0','-vV'],text=True).strip(),'capstone':capstone.__version__}
    disasm='\n'.join(f'{label}\n'+ '\n'.join(f'{i.address:08x} {i.bytes.hex():30} {i.mnemonic} {i.op_str}'.rstrip() for i in decode(b,a)) for label,b,a in [('target',target,START),('compiler',source,0),('caller',caller,0x447ff6c)])+'\n'
    generated={'comparison.json':json.dumps(results,indent=2)+'\n','instructions.txt':disasm,'source.hex':source.hex()+'\n'}
    if '--record' in sys.argv:
        for name,data in generated.items(): (HERE/name).write_text(data, encoding="utf-8")
    else:
        for name,data in generated.items(): require((HERE/name).read_text(encoding="utf-8")==data, 'record replay '+name)
    print('PASS: full extent mismatch retained; 4 relocation bindings; 10 corruption controls; two identical builds')
if __name__=='__main__': main()
