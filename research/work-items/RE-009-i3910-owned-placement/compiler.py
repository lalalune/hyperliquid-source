"""Read the unmodified Rust producers. This program has no #115 input."""
import argparse
import hashlib
import json
import struct
from pathlib import Path

import elftools
from elftools.elf.elffile import ELFFile

# The two --emit-relocs experiments are linked. Other experiments use
# post-ThinLTO objects, including raw exception tables.
SPECS = (
    ('dir-lifetime', '9directory10OwnedDbDir3new17h', 1401),
    ('preflight-evm', '13preflight_evm9preflight17h', 657),
    ('evm-hub', '7evm_hub9build_hub17h', 1212),
    ('evm-open', '8evm_open9OwnedHome4open17h', 1147),
    ('core-hub', '8core_hub9build_hub17h', 949),
    ('evm-hub-owners', '14EvmDirectories7acquire17h', 322),
    ('app', '3hub7new_hub17h', 508),
    ('core-open', '9core_open9OwnedHome4open17h', 2948),
)


def check(condition, detail):
    if not condition:
        raise ValueError(detail)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def word(data, offset):
    return struct.unpack_from('<i', data, offset)[0]


def frame(data, pos):
    size = word(data, pos) + 4
    check(4 <= size <= len(data)-pos, 'bad frame length')
    return data[pos:pos+size]


def object_paths(path, name):
    deps = path / 'deps'
    binary = path / name
    stem, = [p.name for p in deps.glob(name.replace('-', '_')+'-????????????????')
             if p.samefile(binary)]
    for p in sorted(deps.glob(stem + '.*.rcgu.o')):
        with p.open('rb') as f:
            if f.read(4) == b'\x7fELF':
                yield p


def fields(elf, sec, base, n):
    table = elf.get_section_by_name('.rela'+sec.name)
    if table is None:
        return
    syms = elf.get_section(table['sh_link'])
    for r in table.iter_relocations():
        off = r['r_offset'] - base
        if 0 <= off < n:
            sym = syms.get_symbol(r['r_info_sym'])
            label = sym.name
            dst = sym['st_shndx']
            dstsec = elf.get_section(dst) if type(dst) is int else None
            yield off, r['r_info_type'], r['r_addend'], label, dstsec, sym['st_value']


def compiler_frame(elf, sec, addr, size, linked):
    eh = elf.get_section_by_name('.eh_frame')
    data = eh.data()
    if linked:
        starts = []
        pos = 0
        while pos+4 <= len(data):
            raw = frame(data, pos)
            if len(raw) > 16 and word(raw,4) != 0:
                if eh['sh_addr'] + pos + 8 + word(raw,8) == addr:
                    starts.append(pos)
            pos += len(raw)
        pos, = starts
        ptr = eh['sh_addr'] + pos + 17 + word(data,pos+17)
        ls = elf.get_section_by_name('.gcc_except_table')
        # These two frames both use a Rust cleanup-only LSDA.
        src = ls.data()[ptr-ls['sh_addr']:]
        check(src[:3] == b'\xff\xff\x01' and src[3] < 128, 'unsupported LSDA')
        # Call-site table has no type table or action records.
        lsda = src[:4+src[3]]
    else:
        rs = {off: (k, a, sc, symval) for off,k,a,_,sc,symval
              in fields(elf,eh,0,len(data))}
        pos, = [off-8 for off,(k,a,sc,symval) in rs.items()
                if k == 2 and sc and sc.name == sec.name and a+symval == addr]
        if pos+17 in rs:
            k,a,ls,symval = rs[pos+17]
            check(k == 2 and a+symval == 0 and ls.name.startswith('.gcc_except_table'),
                  'bad exception record')
            lsda = ls.data()
        else:
            lsda = b''
    fde = frame(data,pos)
    cie = frame(data,pos+4-word(fde,4))
    check(word(fde,12) == size and fde[16] == (4 if lsda else 0), 'extent/LSDA')
    return dict(cie=cie.hex(), fde=fde.hex(), lsda=lsda.hex())


def lit(elf, sec, pos, name):
    if sec is not None and sec['sh_type'] == 'SHT_NOBITS' and '5NAMES' in sec.name:
        return {'nobits': sec['sh_size'], 'value': pos}
    if sec is None or not sec.name.startswith(('.rodata', '.data.rel.ro')):
        return {}
    # Do not retain build host paths. Capture the payload and the vtable's
    # own function labels, never pointer bytes from the target.
    data = sec.data()
    if sec.name.startswith('.rodata'):
        if name.startswith('.LCPI'):
            data = data[pos:pos+16]
        elif sec.name.startswith('.rodata.str1.'):
            start = pos-sec['sh_addr']
            if start < 0 or start >= len(data):
                return {}
            stop = data.find(b'\0',start)
            if stop < 0 or stop-start > 120 or b'.rs' in data[start:stop]:
                return {}
            data = data[start:stop+1]
        elif len(data) > 128 or b'/' in data and b'.rs' in data:
            return {}
        if data and len(data) <= 128:
            return {'bytes':data.hex()}
    if sec.name.startswith('.data.rel.ro') and len(data) <= 64:
        labels = [[o,s or (d.name if d else '')] for o,k,a,s,d,_ in fields(elf,sec,0,len(data))]
        return {'table':data.hex(), 'entries':labels}
    return {}


def extract(root, name, fragment, size):
    out = []
    linked = name in ('app','evm-hub-owners')
    target = root / ('work/core13-a/target' if name == 'core-open' else 'work/probes') / 'release'
    paths = [target/name] if linked else object_paths(target,name)
    if name == 'park':
        paths = sorted((root/'objects').glob('park.park.*.rcgu.o'))
    for p in paths:
        with p.open('rb') as f:
            elf = ELFFile(f)
            check(elf['e_machine'] == 'EM_X86_64', 'wrong architecture')
            if fragment.encode() not in elf.get_section_by_name('.strtab').data():
                continue
            for sym in elf.get_section_by_name('.symtab').iter_symbols():
                if fragment not in sym.name or sym['st_info']['type'] != 'STT_FUNC':
                    continue
                if sym['st_size'] != size:
                    continue
                sec = elf.get_section(sym['st_shndx'])
                address = sym['st_value']
                pos = address - sec['sh_addr']
                text = sec.data()[pos:pos+size]
                relas = []
                for off,kind,add,label,dest,value in fields(elf,sec,address,size):
                    info = {} if linked else lit(elf,dest,value,label)
                    symbol = label or dest.name
                    relas.append(dict(offset=off,kind=kind,addend=add,symbol=symbol,**info))
                out.append(dict(name=name, symbol=sym.name, linked=linked,
                                text=text.hex(), sha256=digest(text),
                                relas=sorted(relas,key=lambda r:r['offset']),
                                **compiler_frame(elf,sec,address,size,linked)))
    result, = out
    return result


DROP = ('dir-lifetime', 'ArcInner$LT$dir_lifetime..directory..OwnedDbDir', 231)


REGISTRY = (
    ('park', 'Registration6strict17h', 442),
    ('park', 'Registration$u20$as$u20$core..ops..drop..Drop$GT$4drop', 347),
    ('park', 'MutexGuard$LT$parking_lot..raw_mutex..RawMutex', 19),
)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('build',type=Path)
    parser.add_argument('out',type=Path)
    parser.add_argument('--outer-drop',action='store_true')
    parser.add_argument('--registry', action='store_true')
    args = parser.parse_args()
    print('pyelftools',elftools.__version__)
    if args.registry:
        records = []
        specs = REGISTRY
    elif args.outer_drop:
        records = json.loads(args.out.read_text())
        check(len(records)==len(SPECS),'expected original producers first')
        specs = [DROP]
    else:
        records = []
        specs = SPECS
        negative = extract(args.build, DROP[0], DROP[1], 219)
        print('Original static, unplaced destructor',len(negative['text'])//2,negative['sha256'])
    for spec in specs:
        rec = extract(args.build,*spec)
        print(rec['name'],len(rec['text'])//2,len(rec['relas']),rec['sha256'],
              'CIE/FDE/LSDA',*[len(rec[k])//2 for k in ['cie','fde','lsda']])
        records.append(rec)
    args.out.write_text(json.dumps(records,sort_keys=True,indent=2)+'\n')


if __name__=='__main__':
    main()
