#!/usr/bin/env python3
"""Fresh public-code sections. This step does not need access to any node."""
import json
import sys
from hashlib import sha256
from io import BytesIO
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(b):
    return sha256(b).hexdigest()


def encode(doc):
    return (json.dumps(doc, sort_keys=True, separators=(',', ':'))+'\n').encode()


def roots():
    units = {
        'zstd_compress': ['ZSTD_compress_usingCDict', 'ZSTD_compress_usingDict',
                          'ZSTD_compressEnd_public', 'ZSTD_writeFrameHeader'],
        'zstd_decompress': ['ZSTD_getFrameContentSize'],
    }
    for v in range(1, 8):
        names = ['findFrameSizeInfoLegacy']
        names += (['decompress'] if v<5 else
                  ['createDCtx', 'decompress_usingDict', 'freeDCtx', 'getFrameParams'])
        units[f'zstd_v0{v}'] = [f'ZSTDv0{v}_{name}' for name in names]
    return units


def sections(path, unit, names):
    elf=ELFFile(BytesIO(path.read_bytes()))
    require((elf['e_machine'],elf['e_type'])==('EM_X86_64','ET_REL'),'ET_REL x86-64')
    syms=elf.get_section_by_name('.symtab')
    funcs={s.name:s for s in syms.iter_symbols() if s['st_info']['type']=='STT_FUNC'
           and isinstance(s['st_shndx'],int)}
    result={}
    todo=list(names)
    legacy=unit.startswith('zstd_v')
    while todo:
        name=todo.pop()
        if name in result:
            continue
        if name.startswith('.'):
            sec=elf.get_section_by_name(name)
            require(sec and (name.startswith('.rodata.') or name.startswith('.data.rel.ro.')),name)
        else:
            fn=funcs[name]
            sec=elf.get_section(fn['st_shndx'])
            require(sec.name=='.text.'+name and fn['st_value']==0 and sec['sh_flags']==6 and
                    sec.data_size==fn['st_size'],'complete section '+name)
        rel=elf.get_section_by_name('.rela'+sec.name)
        fields=[]
        for r in rel.iter_relocations() if rel else ():
            s=syms.get_symbol(r['r_info_sym'])
            ref=s.name or elf.get_section(s['st_shndx']).name
            a,t,z=r['r_offset'],r['r_info_type'],r['r_addend']
            fields.append([a,t,ref,z])
            if legacy and ref.startswith('.LC'):
                const=elf.get_section(s['st_shndx'])
                off,span=s['st_value'],const['sh_entsize']
                require(span in (8,16) and const.name=='.rodata.cst'+str(span),'constant '+ref)
                result[ref]=dict(size=span,sha256=digest(const.data()[off:off+span]),fields=[])
            elif legacy:
                child=ref.removeprefix('.text.')
                if child in funcs or ref.startswith(('.rodata.','.data.rel.ro.')):
                    todo.append(child)
        result[name]=dict(size=sec.data_size,sha256=digest(sec.data()),fields=fields)
    return result


def capture(work):
    return {unit:sections(work/'z156'/'obj'/(unit+'.c.o'),unit,names)
            for unit,names in roots().items()}


if __name__=='__main__':
    raw=encode(capture(Path(sys.argv[1])))
    require(sys.argv[2:] in ([],['--record']),'options')
    output=HERE/'sections.json'
    if sys.argv[2:]:
        output.write_bytes(raw)
    require(output.read_bytes()==raw,'fresh compiler output')
    print('PASS sections.json',digest(raw))
