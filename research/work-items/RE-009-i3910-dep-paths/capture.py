"""Collect R_X86_64_64 edges to complete unlinked leaf sections without a node ELF."""
from argparse import ArgumentParser
from hashlib import sha256
import io
import json
from pathlib import Path
import struct
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from map import HERE,need

# The parent rlib section is identified by the independent sysroot data census.
STD_PARENT='.data.rel.ro..Lanon.eb89d4395b0ead844ef0b45b8b54da85.367'
SUFFIX={'base64':'src/encode.rs','rayon':'src/slice/mod.rs','shlex':'src/bytes.rs'}
ORDER=('base64','rayon','shlex','std')

def digest(raw):
    return sha256(raw).hexdigest()


def extract(path,aliases=None):
    data=path.read_bytes()
    if aliases and not any(s.encode() in data for s in SUFFIX.values()):
        return
    obj=ELFFile(io.BytesIO(data))
    need(obj['e_type']=='ET_REL' and obj['e_machine']=='EM_X86_64' and obj.little_endian,'x86-64 object')
    sections=list(obj.iter_sections())
    rels={s['sh_info']:s for s in sections if isinstance(s,RelocationSection)}
    for index,table in sorted(rels.items()):
        parent=sections[index]
        if parent['sh_size']!=24 or not parent.name.startswith('.data.rel.ro.'):
            continue
        if not aliases and parent.name!=STD_PARENT:
            continue
        refs=list(table.iter_relocations())
        if len(refs)!=1 or refs[0]['r_offset']!=0:
            continue
        ref=refs[0]
        sym=sections[table['sh_link']].get_symbol(ref['r_info_sym'])
        j=sym['st_shndx']
        if not isinstance(j,int) or j<=0:
            continue
        raw=parent.data()
        zero,length,line,col=struct.unpack('<QQII',raw)
        leaf=sections[j]
        content=leaf.data()
        name='std'
        if aliases:
            names=[k for k,s in SUFFIX.items() if content.endswith(('/'+s).encode()+b'\x00')]
            if not names:
                continue
            name,=names
            need(content[:-1].decode().split('/')[-len(SUFFIX[name].split('/'))-1]==aliases[name],'crate mapping')
            need(line>0 and col>0 and content.count(b'\x00')==1,'Location string')
            need(leaf['sh_flags']==0x32 and leaf['sh_entsize']==1 and len(content)==length+1,'string pool')
        else:
            need(leaf['sh_flags']==2 and len(content)==length and col==0,'SimpleMessage section')
        need(leaf.name.startswith('.rodata') and j not in rels and leaf['sh_type']=='SHT_PROGBITS','relocation-free source')
        need(zero==0 and sym['st_value']==0 and ref['r_info_type']==1 and ref['r_addend']==0,'plain ABS64')
        yield name,content,dict(object=path.name,object_sha256=digest(data),input_section=leaf.name,
            input_index=j,file_offset=leaf['sh_offset'],flags=leaf['sh_flags'],alignment=leaf['sh_addralign'],
            input_length=len(content),body_sha256=digest(content),referrer=parent.name,referrer_index=index,
            parent=raw.hex(),length=length,kind=ref['r_info_type'],field=ref['r_offset'],addend=ref['r_addend'])


def capture(folder):
    out={}
    mapping=json.loads((HERE/'map.json').read_text(encoding="utf-8"))
    for mode in ('selected','control'):
        rows={}
        values={}
        for p in sorted((folder/mode/'objects').glob('*.o')):
            for name,value,r in extract(p,mapping[mode]):
                need(values.setdefault(name,value)==value,'one path per crate')
                rows.setdefault(name,[]).append(r)
        need({k:len(v) for k,v in rows.items()}==dict(base64=3,rayon=1,shlex=3),'Location count')
        if mode=='selected':
            (name,value,row),=extract(folder/'libstd.o')
            values[name]=value
            rows[name]=[row]
            row['member']=(folder/'member.txt').read_text(encoding="utf-8").strip()
            row['rlib_sha256']=(folder/'libstd.sha256').read_text(encoding="utf-8").strip()
        out[mode]={k:dict(raw=values[k].hex(),refs=rows[k]) for k in ORDER if k in values}
    return out


if __name__=='__main__':
    args=ArgumentParser()
    args.add_argument('build',type=Path)
    args.add_argument('output',type=Path)
    opts=args.parse_args()
    doc=capture(opts.build)
    opts.output.mkdir()
    payload=b''.join(bytes.fromhex(doc['selected'][name]['raw']) for name in ORDER)
    (opts.output/'compiled.bin').write_bytes(payload)
    (opts.output/'compiler.json').write_text(json.dumps(doc,indent=2)+'\n', encoding="utf-8")
    for mode,records in doc.items():
        for name,spec in records.items():
            print(mode,name,len(spec['refs']),'parent(s)',spec['refs'][0]['length'],'logical bytes',
                  len(bytes.fromhex(spec['raw'])),'section bytes',spec['refs'][0]['body_sha256'])
    print('source',len(payload),'bytes',digest(payload))
