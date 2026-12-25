"""Extract fresh ET_REL bodies and relocation records without reading a node."""
from pathlib import Path
from hashlib import sha256
from io import BytesIO
import json
import sys

from elftools.elf.elffile import ELFFile

HERE=Path(__file__).resolve().parent
KIND={
    'zstd_common': ('ZSTD_versionNumber','ZSTD_isError'),
    'zstd_decompress': ('ZSTD_decompress_usingDict','ZSTD_decompressMultiFrame',
                        'ZSTD_decompressBegin_usingDict','ZSTD_decodeFrameHeader','ZSTD_getFrameHeader_advanced'),
    'zstd_decompress_block': ('ZSTD_decompressBlock_internal',),
    'format': ('UncompressSerializedBlock','UncompressBlockData')
}


def require(ok,msg):
    if not ok:
        raise ValueError(msg)


def digest(data):
    return sha256(data).hexdigest()


def encode(data):
    return (json.dumps(data,sort_keys=True,indent=1)+'\n').encode()


def capture(path,unit):
    raw=path.read_bytes()
    e=ELFFile(BytesIO(raw))
    require((e['e_machine'],e['e_type'])==('EM_X86_64','ET_REL'),'object ABI')
    syms=e.get_section_by_name('.symtab')

    def relocs(section):
        rel=e.get_section_by_name('.rela'+section.name)
        fields=[]
        for r in rel.iter_relocations() if rel else ():
            s=syms.get_symbol(r['r_info_sym'])
            name=s.name or e.get_section(s['st_shndx']).name
            fields.append([r['r_offset'],r['r_info_type'],name,r['r_addend']])
        return fields

    records={}
    for name in KIND[unit]:
        s,=[s for s in syms.iter_symbols()if s['st_info']['type']=='STT_FUNC' and
            (name==s.name or unit=='format' and name in s.name and not s.name.endswith('.cold'))]
        text=e.get_section(s['st_shndx'])
        require(text.name=='.text.'+s.name and s['st_value']==0 and text['sh_flags']==6 and
                text.data_size==s['st_size'],'complete input section '+name)
        row=dict(unit=unit,symbol=s.name,size=text.data_size,sha256=digest(text.data()),
                 fields=relocs(text))
        if name in ('ZSTD_decompressMultiFrame','UncompressBlockData'):
            table=e.get_section_by_name('.rodata.'+s.name)
            reloc=relocs(table)
            require(bytes(len(reloc)*4)==table.data(),'unexpected table initializer')
            require(all(r[:3]==[4*i,2,text.name] for i,r in enumerate(reloc)),'table references')
            row['table_addends']=[r[3]for r in reloc]
        records[name]=row
    return records


def extract(work):
    results={}
    for unit in KIND:
        if unit=='format':
            rec=capture(work/'pinned-format.o',unit)
            require(rec==capture(work/'current-format.o',unit),'header disagreement')
        else:
            rec=capture(work/'z156/obj'/(unit+'.c.o'),unit)
        results.update(rec)
    return results


if __name__=='__main__':
    require(sys.argv[2:] in ([],['--record']),'usage: objects43.py OUTDIR [--record]')
    doc=extract(Path(sys.argv[1]))
    raw=encode(doc)
    saved=HERE/'objects.json'
    if sys.argv[2:]:
        saved.write_bytes(raw)
    require(saved.read_bytes()==raw,'compiler output differs')
    print('PASS objects.json',digest(raw))
    print('complete sections',len(doc),'bytes',sum(x['size']for x in doc.values()),
          'code RELA',sum(len(x['fields'])for x in doc.values()),
          'table RELA',sum(len(x.get('table_addends',[]))for x in doc.values()))
