"""Static #115 LtHash RMP call chain. No target or probe execution."""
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
WINDOW_PREFIX = 'node115-abci-lthash-rmp-'
INNER, OUTER = 0x36c5b50, 0x38c20b0
HELPERS = dict(write_map_len=0x3d4f6d0, write_array_len=0x3d50270,
               write_str=0x41c6110, write_uint=0x3d517e0, serialize_bytes=0x4199e30)
KEYS = dict(n_elements=0x79da94, n_bytes=0x79da9e, hash=0x459eb4,
            accounts_hash=0x7a1422, contracts_hash=0x7a142f, storage_hash=0x7a143d)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def build_delta(records, bodies_sha, census_sha):
    item = str(ITEMS/HERE.name)
    evidence, source = item+'/census.json', item+'/bodies.bin'
    r = records[0]
    if not (r['start'] == INNER and r['end'] == INNER+405):
        raise AssertionError()
    window = dict(id=WINDOW_PREFIX+'36c5b50', component='abci', target='node115',
                  label='LtHash MessagePack serializer, two counters and 2048 bytes (0x36c5b50)',
                  start=INNER, end=r['end'], target_body_sha256=r['target_body_sha256'],
                  source_kind='first-party clean-room rebuild',
                  boundary_basis='Complete #115 .text FDE, three calls from 0x38c20b0, full rustc 1.95.0 symbol',
                  evidence=evidence, source=dict(path=source, encoding='binary', offset=0,
                  length=405, body_sha256=r['source_body_sha256']),
                  relocations=dict(path=evidence, pointer=['records',0,'relocations']))
    return dict(windows=[window], evidence_sha256={source:bodies_sha, evidence:census_sha})


def build(root, units, internal=False):
    out = root/('internal' if internal else str(units))
    out.mkdir()
    flags = ['rustc','+1.95.0','--edition=2021','-Copt-level=3','-Coverflow-checks=yes',
             '-Clto=thin','-Csave-temps',f'-Ccodegen-units={units}']
    if internal:
        flags.extend(['--cfg','internal_only','-Adead_code'])
    deps = root/'release/deps'
    flags.extend(['-L','dependency='+str(deps)])
    for name in ('serde','tikv_jemallocator','fu','anyhow'):
        lib, = deps.glob('lib'+name+'-*.rlib')
        flags.extend(['--extern',name+'='+str(lib)])
    subprocess.run([*flags, HERE/'lt.rs','--out-dir',out], check=True)
    funcs = {}
    for obj in out.glob('lt.lt*.rcgu.o'):
        elf = ELFFile(io.BytesIO(obj.read_bytes()))
        for sym in elf.get_section_by_name('.symtab').iter_symbols():
            if sym['st_info']['type']!='STT_FUNC' or not sym['st_size']:
                continue
            if '..LtHash' not in sym.name and not any(k in sym.name for k in HELPERS):
                continue
            sec = elf.get_section(sym['st_shndx'])
            if not (sym['st_value']==0 and sym['st_size']==sec.data_size):
                raise AssertionError()
            if not (sym.name not in funcs):
                raise AssertionError()
            funcs[sym.name] = elf,sec
    return funcs


def symbol(funcs, plural):
    key = '..LtHashes$' if plural else '..LtHash$'
    names = []
    for name,(elf,sec) in funcs.items():
        if key not in name or '9serialize17' not in name:
            continue
        syms = elf.get_section_by_name('.symtab')
        if any('write_map_len' in syms.get_symbol(r['r_info_sym']).name for r in
               elf.get_section_by_name('.rela'+sec.name).iter_relocations()):
            names.append(name)
    name, = names
    return name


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
    if not (f[:4]+f[12:]==g[:4]+g[12:]):
        raise AssertionError()
    return dict(cie=cie.hex(),source=f.hex(),target=g.hex(),fde_va=hex(row['fde']),
                equal_fixed=f[:4]+f[12:]==g[:4]+g[12:])


def compare(funcs,img,ends,fdes):
    decoder = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    decoder.detail = True
    def read(a,n):
        off = img.offset(a)
        return img.data[off:off+n]
    if not (read(0x422f172,1)==b'\xe8'):
        raise AssertionError()
    if not (0x422f177+struct.unpack('<i',read(0x422f173,4))[0]==OUTER):
        raise AssertionError()
    if not (ends[0x422f030]>0x422f176):
        raise AssertionError()
    rows,blob,gaps = [],b'',{}
    for a in [INNER,OUTER]:
        name = symbol(funcs,a==OUTER)
        elf,sec = funcs[name]
        raw = sec.data()
        if not (img.within(a,'.text') and ends[a]==a+len(raw)==fdes[a]['end']):
            raise AssertionError()
        target = read(a,len(raw))
        syms = elf.get_section_by_name('.symtab')
        ins = list(decoder.disasm(target,a))
        if not (sum(i.size for i in ins)==len(raw)):
            raise AssertionError()
        operands = {i.address+i.size-a-4:i for i in ins if i.mnemonic in ('call','lea')}
        fields,bindings = [],[]
        for r in elf.get_section_by_name('.rela'+sec.name).iter_relocations():
            sym = syms.get_symbol(r['r_info_sym'])
            off,kind = r['r_offset'],r['r_info_type']
            i = operands[off]
            if not (r['r_addend']==-4 and raw[off:off+4]==bytes(4)):
                raise AssertionError()
            if kind==2:
                if not (i.mnemonic=='lea' and i.disp_size==4 and i.disp_offset==i.size-4):
                    raise AssertionError()
                data = elf.get_section(sym['st_shndx']).data()[sym['st_value']:]
                key, = [k for k in KEYS if data.startswith(k.encode())]
                dst = KEYS[key]
                if not (read(dst,len(key))==key.encode()):
                    raise AssertionError()
                if not (read(i.address+i.size,5)==b'\xba'+struct.pack('<I',len(key))):
                    raise AssertionError()
            else:
                if not (kind==4 and i.mnemonic=='call' and i.imm_size==4 and i.imm_offset==i.size-4):
                    raise AssertionError()
                if sym.name==symbol(funcs,False):
                    key,dst = 'LtHash',INNER
                    if not (a==OUTER):
                        raise AssertionError()
                else:
                    key, = [k for k in HELPERS if k in sym.name]
                    dst = HELPERS[key]
                    helper = funcs[sym.name][1].data()
                    n = ends[dst]-dst
                    if not (len(helper)!=n):
                        raise AssertionError()
                    gaps[key] = dict(start=hex(dst),extent=n,source_extent=len(helper),
                                     target_sha256=digest(read(dst,n)),source_sha256=digest(helper))
            fields.append(dict(offset=off,type=kind,size=4,addend=-4))
            bindings.append([off,key,hex(dst),sym.name])
        if not (len(fields)==11 and len({x[0] for x in bindings})==11):
            raise AssertionError()
        if not ([x[1] for x in bindings if x[1] in KEYS]==list(KEYS)[0:3 if a==INNER else 6][-3:]):
            raise AssertionError()
        if not (sum(x[1]=='LtHash' for x in bindings)==(3 if a==OUTER else 0)):
            raise AssertionError()
        mask = {off+j for off,*_ in bindings for j in range(4)}
        def accepts(buf):
            return (len(buf)==len(raw) and all(buf[j]==v or j in mask for j,v in enumerate(raw))
                    and all(a+off+4+struct.unpack_from('<i',buf,off)[0]==int(dst,16)
                            for off,_,dst,_ in bindings))
        if not (accepts(target) and not accepts(target[:-1]) and not accepts(target+b'\0')):
            raise AssertionError()
        for j in range(len(target)):
            bad = bytearray(target)
            bad[j] ^= 1
            if not (not accepts(bad)):
                raise AssertionError()
        rows.append(dict(start=a,end=ends[a],name=name,source_offset=len(blob),
                         source_body_sha256=digest(raw),target_body_sha256=digest(target),
                         target_hex=target.hex(),relocations=fields,bindings=bindings,
                         raw_equal=sum(x==y for x,y in zip(raw,target)),fixed=len(raw)-len(mask),
                         frame=unwind(elf,sec,img,fdes[a])))
        blob += raw
    if not (len(gaps)==5):
        raise AssertionError()
    return rows,blob,gaps


def main():
    img = Image(TARGET.read_bytes())
    ends = dict(load_fdes(img.data))
    fdes = {r['start']:r for r in eh_frame_records(img.data)[1] if r['start'] in (INNER,OUTER)}
    lock = digest((PROBE/'Cargo.lock').read_bytes())
    if not (lock=='a42ec9c8a34f24be0cca6078b48891089e2c37248750091c17683cc2b1bf4429'):
        raise AssertionError()
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        root = Path(tmp)
        subprocess.run(['cargo','+1.95.0','build','--locked','--offline','--release','-j3',
                        '--manifest-path',PROBE/'Cargo.toml','--target-dir',root],check=True)
        results = []
        for attempt in (1,2):
            funcs = build(root,8)
            results.append(compare(funcs,img,ends,fdes))
            (root/'8').rename(root/f'build{attempt}')
        if not (results[0]==results[1]):
            raise AssertionError()
        rows,blob,gaps = results[0]
        ctrl = build(root,16)
        neg = ctrl[symbol(ctrl,False)][1].data()
        if not (len(neg)==344):
            raise AssertionError()
        local = build(root,8,internal=True)
        short = local[symbol(local,False)][1].data()
        if not (len(short)==402):
            raise AssertionError()
        if not (blob[0x159:0x15c]==bytes.fromhex('4889d8')):
            raise AssertionError()
        if not (short[0x159:0x15d]==blob[0x15c:0x160]):
            raise AssertionError()
    doc = dict(sha256=SHA,lock=lock,records=rows,helper_mismatches=gaps,
               cgu16_negative=neg.hex(),internal_negative=short.hex(),caller_site='0x422f172')
    for r in rows:
        print(hex(r['start']),r['end']-r['start'],'bytes',r['raw_equal'],'raw equal',
              r['fixed'],'fixed',len(r['bindings']),'bindings, fixed FDE',r['frame']['equal_fixed'])
    print('Two builds agree. All byte and length mutations rejected. CGU16 inner',len(neg),'internal',len(short))
    print('Helper lengths (compiled, target)',[(k,v['source_extent'],v['extent']) for k,v in gaps.items()])
    for fn,data in [('bodies.bin',blob),('census.json',(json.dumps(doc,indent=2)+'\n').encode())]:
        if sys.argv[1:]==['--write']:
            (HERE/fn).write_bytes(data)
        else:
            if not ((HERE/fn).read_bytes()==data):
                raise AssertionError()


if __name__=='__main__':
    main()
