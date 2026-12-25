"""Derive a build-root mapping from disjoint, length-delimited Rust Locations."""
from hashlib import sha256
import io
import json
from pathlib import Path
import struct
import tomllib
from elftools.elf.elffile import ELFFile

TARGET='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
HERE=Path(__file__).resolve().parent
FOLDERS={'base64':Path('src/node115-db/vendor/base64-0.20.0'),
         'rayon':Path('src/node115-risk-spot-keyed-refresh/vendor/rayon-1.10.0'),
         'shlex':Path('src/node115-db/vendor/shlex-1.3.0')}

def need(v,message):
    if not v:
        raise ValueError(message)

def package_names():
    out={}
    for name,folder in FOLDERS.items():
        package=tomllib.loads((folder/'Cargo.toml').read_text())['package']
        need(name==package['name'] and folder.name==name+'-'+package['version'],'package identity')
        out[name]=(name,folder.name)
    return out

def offsets(elf):
    rows={}
    for r in elf.get_section_by_name('.rela.dyn').iter_relocations():
        if r['r_info_type']==8 and r['r_info_sym']==0:
            need(r['r_offset'] not in rows,'repeated addend')
            rows[r['r_offset']]=r['r_addend']
    return rows

def reader(elf,data):
    sections={name:elf.get_section_by_name(name) for name in ('.data.rel.ro','.rodata','.text')}
    def get(section,a,n):
        s=sections[section]
        delta=a-s['sh_addr']
        need(0<=delta<=s['sh_size']-n,section)
        p=s['sh_offset']+delta
        return data[p:p+n]
    return get

def mapping(elf,data,pointers):
    get=reader(elf,data)
    labels=package_names()
    anchors=[]
    prefixes=set()
    kinds={}
    # These file names are unrelated to the three file-name leaves under test.
    for at,name,suffix in ((0x6403070,'base64','src/engine/fast_portable/mod.rs'),
                           (0x642ccd0,'rayon','src/iter/collect/consumer.rs'),
                           (0x64440b0,'rayon','src/iter/plumbing/mod.rs')):
        zero,n,line,col=struct.unpack('<QQII',get('.data.rel.ro',at,24))
        need(zero==0 and n<256 and min(line,col)>0,'anchor object')
        address=pointers[at]
        filename=get('.rodata',address,n).decode('ascii')
        tail='/'+suffix
        need(filename.endswith(tail) and (FOLDERS[name]/suffix).is_file(),'different source file')
        prefix,spelling=filename[:-len(tail)].rsplit('/',1)
        need(spelling in labels[name],'unsupported package spelling')
        prefixes.add(prefix)
        kinds.setdefault(name,set()).add(spelling)
        anchors.append(dict(slot=hex(at),address=hex(address),path=filename,length=n,line=line,column=col))
    prefix,=prefixes
    base,=kinds['base64']
    rayon,=kinds['rayon']
    # No second shlex path is assumed. Select the version spelling using
    # only the length words in the three Location objects, before reading
    # the destination or any of its characters.
    lengths={struct.unpack('<Q',get('.data.rel.ro',a+8,8))[0] for a in (0x64c2998,0x64c29b0,0x64c29c8)}
    width,=lengths
    test={v:len((prefix+'/'+v+'/src/bytes.rs').encode()) for v in labels['shlex']}
    shlex,=[s for s,n in test.items() if n==width]
    selected=dict(base64=base,rayon=rayon,shlex=shlex)
    control={k:next(s for s in labels[k] if s!=v) for k,v in selected.items()}
    return dict(target=TARGET,anchors=anchors,prefix=prefix,shlex_lengths=test,selected=selected,control=control)

if __name__=='__main__':
    data=Path('artifacts/node/115/hl-node').read_bytes()
    need(sha256(data).hexdigest()==TARGET,'wrong node')
    elf=ELFFile(io.BytesIO(data))
    print(json.dumps(mapping(elf,data,offsets(elf)),indent=2))
