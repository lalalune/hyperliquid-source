"""RE-001 #115 checkpoint removal, static comparison of the two caller bodies."""
import hashlib
import io
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ITEMS = Path('research/work-items')
sys.path[:0] = ['tools', str(ITEMS/'RE-001-node115-fde-component-ownership')]
from ownership import Image, TARGET, SHA, load_fdes
from fde_extents import eh_frame_records

PROBE = ITEMS/'RE-009-node115-abci-rmp-u64-serialize-field/probe'
WINDOW_PREFIX = 'node115-abci-checkpoint-removal-'
START = dict(slot=0x3c27a20, account=0x3c27ba0)
CALLERS = {
    'slot': [(0x38c3240,0x38c364d), (0x434d2c0,0x434d749),
             (0x434d2c0,0x434d7e5), (0x434d2c0,0x434d875)],
    'account': [(0x38c2a40,0x38c2d1b), (0x38c3240,0x38c34f9), (0x434d2c0,0x434d713)]
}
DEST = dict(get_slot=0x3d48700, get_account=0x3d48970, hash_slot=0x3c29370,
            hash_account=0x3c29090, del_slot=0x3d4c6a0, del_account=0x3d4c310,
            xof=0x36c6100, _rjem_sdallocx=0x64df4a0)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def build_delta(records, bodies_sha, census_sha):
    packet = str(ITEMS/HERE.name)
    evidence, source = packet+'/census.json', packet+'/bodies.bin'
    if not ([r['start'] for r in records]==list(START.values())):
        raise AssertionError()
    rows = []
    for j,r in enumerate(records):
        addr = hex(r['start'])
        rows.append(dict(id=WINDOW_PREFIX+addr[2:], component='abci', target='node115',
                    label=f"Checkpoint {r['family']} removal with LtHash subtraction ({addr})",
                    start=r['start'], end=r['end'], target_body_sha256=r['target_body_sha256'],
                    source_kind='first-party clean-room rebuild',
                    boundary_basis='Complete #115 .text FDE and rustc 1.95.0 symbol. Four helper calls and one allocator reference checked.',
                    evidence=evidence, source=dict(path=source,encoding='binary',offset=r['source_offset'],
                    length=r['end']-r['start'], body_sha256=r['source_body_sha256']),
                    relocations=dict(path=evidence,pointer=['records',j,'relocations'])))
    return dict(windows=rows,evidence_sha256={source:bodies_sha,evidence:census_sha})


def build(root, label, negative=False):
    out = root/label
    out.mkdir()
    deps = root/'release/deps'
    flags = ['rustc','+1.95.0','--edition=2021','--crate-type=cdylib','-Copt-level=3',
             '-Coverflow-checks=yes','-Clto=thin','-Csave-temps','-Ccodegen-units=1',
             '-L','dependency='+str(deps)]
    for name in ('tikv_jemallocator','anyhow'):
        lib, = deps.glob('lib'+name+'-*.rlib')
        flags.extend(['--extern',name+'='+str(lib)])
    src = HERE/'remove.rs'
    if negative:
        src = out/'remove.rs'
        src.write_text((HERE/'remove.rs').read_text().replace('Err(_e)', 'Err(_)'))
    subprocess.run([*flags,src,'--out-dir',out],check=True)
    obj, = out.glob('remove.remove*.rcgu.o')
    return ELFFile(io.BytesIO(obj.read_bytes()))


def unwind(elf,sec,img,row):
    syms = elf.get_section_by_name('.symtab')
    frame = elf.get_section_by_name('.eh_frame').data()
    rel, = [r for r in elf.get_section_by_name('.rela.eh_frame').iter_relocations()
            if elf.get_section(syms.get_symbol(r['r_info_sym'])['st_shndx']).name==sec.name]
    if not (rel['r_info_type']==2 and rel['r_addend']==0):
        raise AssertionError()
    off = rel['r_offset']-8
    def record(buf,i):
        n = struct.unpack_from('<I',buf,i)[0]
        return buf[i:i+4+n]
    cie = record(frame,off+4-struct.unpack_from('<I',frame,off+4)[0])
    if not (cie == record(img.data,img.offset(row['cie']))):
        raise AssertionError()
    if not (row['lsda'] is None and elf.get_section_by_name('.gcc_except_table.'+sec.name[6:]) is None):
        raise AssertionError()
    f,g = record(frame,off),record(img.data,img.offset(row['fde']))
    # Final input FDE has four additional DW_CFA_nop bytes. Retain both
    # record lengths and compare the complete shared instruction stream.
    extra = 4 if row['start']==START['slot'] else 0
    if not (len(g)==64 and len(f)==64+extra and f[12:]==g[12:]+bytes(extra)):
        raise AssertionError()
    if not (struct.unpack_from('<i',g,8)[0]+row['fde']+8==row['start']):
        raise AssertionError()
    return dict(cie=cie.hex(),source=f.hex(),target=g.hex(),fde_va=hex(row['fde']),
                extra_source_nops=extra,equal_fixed=f[:4]+f[12:]==g[:4]+g[12:])


def compare(elf,img,ends,fdes):
    cs = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    cs.detail = True
    syms = elf.get_section_by_name('.symtab')
    def read(a,n):
        off = img.offset(a)
        return img.data[off:off+n]
    def calls(a):
        return [i.operands[0].imm for i in cs.disasm(read(a,ends[a]-a),a)
                if i.mnemonic=='call' and i.imm_size==4]
    if not (img.relative[DEST['_rjem_sdallocx']]==0x635de30):
        raise AssertionError()
    rows,blob = [],b''
    for family,a in START.items():
        sym, = syms.get_symbol_by_name('remove_'+family)
        sec = elf.get_section(sym['st_shndx'])
        raw = sec.data()
        if not (sym['st_info']['type']=='STT_FUNC' and sym['st_value']==0):
            raise AssertionError()
        if not (img.within(a,'.text') and sym['st_size']==len(raw)==ends[a]-a==fdes[a]['end']-a):
            raise AssertionError()
        target = read(a,len(raw))
        if not (read(ends[a],8)==b'\xcc'*8):
            raise AssertionError()
        for parent,pc in CALLERS[family]:
            if not (parent<=pc<ends[parent]-4 and read(pc,1)==b'\xe8'):
                raise AssertionError()
            if not (pc+5+struct.unpack('<i',read(pc+1,4))[0]==a):
                raise AssertionError()
        key,decode = (0x3d47d20,0x3d48180) if family=='slot' else (0x3d48020,0x3d48330)
        get,element,delete = [prefix+family for prefix in ('get_','hash_','del_')]
        if not ([k for k in calls(DEST[get]) if k in (key,decode)]==[key,decode]):
            raise AssertionError()
        if not (key in calls(DEST[delete])):
            raise AssertionError()
        if not (0x3d9e820 in calls(DEST[element])):
            raise AssertionError()
        ins = list(cs.disasm(target,a))
        if not (sum(i.size for i in ins)==len(raw)):
            raise AssertionError()
        operands = {i.address+i.size-a-4:i for i in ins if i.mnemonic=='call'}
        fields,bindings = [],[]
        for r in elf.get_section_by_name('.rela'+sec.name).iter_relocations():
            s = syms.get_symbol(r['r_info_sym'])
            off,kind = r['r_offset'],r['r_info_type']
            i = operands[off]
            if not (r['r_addend']==-4 and raw[off:off+4]==bytes(4)):
                raise AssertionError()
            if kind==4:
                if not (i.imm_size==4 and i.imm_offset==1 and i.size==5):
                    raise AssertionError()
                adapter = elf.get_section(s['st_shndx'])
                if not (adapter.data()==bytes.fromhex('ff2500000000')):
                    raise AssertionError()
                edge, = elf.get_section_by_name('.rela'+adapter.name).iter_relocations()
                if not ((edge['r_info_type'],edge['r_addend'],edge['r_offset'])==(9,-4,2)):
                    raise AssertionError()
                name = syms.get_symbol(edge['r_info_sym']).name
                via = adapter.name
            else:
                if not (kind==9 and i.disp_size==4 and i.disp_offset==2 and i.size==6):
                    raise AssertionError()
                if not (i.operands[0].mem.base==capstone.x86.X86_REG_RIP):
                    raise AssertionError()
                name,via = s.name,None
            fields.append(dict(offset=off,type=kind,size=4,addend=-4))
            bindings.append([off,name,hex(DEST[name]),via])
        if not ([b[1] for b in bindings]==[get,'_rjem_sdallocx',element,'xof',delete]):
            raise AssertionError()
        if not (len(operands)==6 and bytes(ins[-2].bytes)==b'\xff\x10'):
            raise AssertionError()
        mask = {off+j for off,*_ in bindings for j in range(4)}
        def accepts(buf):
            return (len(buf)==len(raw) and all(buf[j]==v or j in mask for j,v in enumerate(raw))
                    and all(a+off+4+struct.unpack_from('<i',buf,off)[0]==int(dst,16)
                            for off,_,dst,_ in bindings))
        if not (accepts(target) and not accepts(target[:-1]) and not accepts(target+b'\xcc')):
            raise AssertionError()
        for j in range(len(target)):
            bad = bytearray(target)
            bad[j] ^= 1
            if not (not accepts(bad)):
                raise AssertionError()
        rows.append(dict(start=a,end=ends[a],family=family,source_offset=len(blob),
                         source_body_sha256=digest(raw),target_body_sha256=digest(target),
                         target_hex=target.hex(),relocations=fields,bindings=bindings,
                         callers=CALLERS[family],key=hex(key),decode=hex(decode),
                         raw_equal=sum(x==y for x,y in zip(raw,target)),fixed=len(raw)-len(mask),
                         frame=unwind(elf,sec,img,fdes[a])))
        blob += raw
    return rows,blob


def main():
    img = Image(TARGET.read_bytes())
    if not (digest(img.data)==SHA):
        raise AssertionError()
    ends = dict(load_fdes(img.data))
    fdes = {r['start']:r for r in eh_frame_records(img.data)[1] if r['start'] in START.values()}
    lock = digest((PROBE/'Cargo.lock').read_bytes())
    if not (lock=='a42ec9c8a34f24be0cca6078b48891089e2c37248750091c17683cc2b1bf4429'):
        raise AssertionError()
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        root = Path(tmp)
        subprocess.run(['cargo','+1.95.0','build','--locked','--offline','--release','-j3',
                        '--manifest-path',PROBE/'Cargo.toml','--target-dir',root],check=True)
        rows,blob = compare(build(root,'first'),img,ends,fdes)
        if not ((rows,blob)==compare(build(root,'second'),img,ends,fdes)):
            raise AssertionError()
        ctrl = build(root,'control',True)
        gaps = {}
        for name,a in START.items():
            bad = ctrl.get_section_by_name('.text.remove_'+name).data()
            if not (len(bad)!=ends[a]-a):
                raise AssertionError()
            gaps[name]=dict(length=len(bad),body=bad.hex())
    doc = dict(sha256=SHA,lock=lock,records=rows,unbound_error_negative=gaps,
               free_slot_target='0x635de30')
    print('node #115',SHA)
    for r in rows:
        print(hex(r['start']),r['end']-r['start'],'bytes',r['raw_equal'],'raw equal',
              r['fixed'],'fixed',len(r['bindings']),'bindings, fixed FDE',r['frame']['equal_fixed'])
        print('Err(_) control',gaps[r['family']]['length'],'bytes')
    print('Two builds agree. Rejected one bit flip per byte and both length mutations.')
    for fn,data in [('bodies.bin',blob),('census.json',(json.dumps(doc,indent=2)+'\n').encode())]:
        if sys.argv[1:]==['--write']:
            (HERE/fn).write_bytes(data)
        else:
            if not ((HERE/fn).read_bytes()==data):
                raise AssertionError()


if __name__=='__main__':
    main()
