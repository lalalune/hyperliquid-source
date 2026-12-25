#!/usr/bin/env python3
"""Extract unlinked post-ThinLTO compiler sections. No captured image input."""
from collections import defaultdict
from hashlib import sha256
from pathlib import Path
import sys
import json
from elftools.elf.elffile import ELFFile

sys.dont_write_bytecode = True
sys.path.insert(0,str(Path.cwd()/'tools'))
from unwind_compare_115 import Object, FIELDS

ARCHIVE = {
    'fixed': (2055, ('9any_inner', 'FixedVisitorKj14_')),
    'option': (265, ('deserialize_option', 'OptionVisitor', 'Address')),
    'visit': (133, ('TransactionSignedWire', 'visit_u8', 'decode5Error'))}
STORED = {'bytes': (2137, ('9any_inner',))}


def sha(data):
    return sha256(data).hexdigest()


def extract(directory, pattern, wants, nested=True):
    index = defaultdict(list)
    units = {}
    roots = defaultdict(list)
    named = {}
    paths = sorted(directory.glob(pattern))
    for p in paths:
        with p.open('rb') as f:
            elf = ELFFile(f)
            for s in elf.get_section_by_name('.symtab').iter_symbols():
                k = s['st_shndx']
                if not isinstance(k, int) or not s.name or s['st_info']['type'] not in (
                        'STT_FUNC', 'STT_OBJECT', 'STT_NOTYPE'):
                    continue
                pos = (p,k,s['st_value'],s['st_size'])
                index[s.name].append(pos)
                for name, (n,tokens) in wants.items():
                    if s['st_info']['type'] == 'STT_FUNC' and s['st_size'] == n and all(
                            t in s.name for t in tokens):
                        roots[name].append(pos)
                        named[name] = s.name
    files = {}
    def section(position, nested):
        p,k,offset,size = position
        with p.open('rb') as f:
            elf = ELFFile(f)
            sec = elf.get_section(k)
            data = sec.data()
            if sec.name == '.rodata.str1.1' and size and offset + size <= len(data):
                return dict(object=p.name,section=sec.name,offset=offset,
                            raw=data[offset:offset+size].hex(),relocations=[])
            if offset != 0 or (size != 0 and size != len(data)):
                raise ValueError(('partial section',p.name,sec.name,offset,size,len(data)))
            files[p.name] = sha(p.read_bytes())
            row = dict(object=p.name, section=sec.name, raw=data.hex(), relocations=[])
            relocs = elf.get_section_by_name('.rela'+sec.name)
            if relocs:
                symbols = elf.get_section(relocs['sh_link'])
                for r in relocs.iter_relocations():
                    s = symbols.get_symbol(r['r_info_sym'])
                    slot = s['st_shndx']
                    other = None
                    if isinstance(slot, int):
                        symbol = s.name or elf.get_section(slot).name
                        other = p,slot,s['st_value'],s['st_size']
                    else:
                        symbol = s.name
                        if len(index[symbol]) == 1:
                            other, = index[symbol]
                    v = [r['r_offset'], r['r_info_type'], r['r_addend'],symbol]
                    row['relocations'].append(v)
                    if nested and other and symbol not in units:
                        units[symbol] = section(other, False)
            return row
    result = {}
    for label in wants:
        (pos,) = roots[label]
        r = result[label] = section(pos, nested or label in ("deserialize", "system", "method"))
        if not nested:
            r["symbol"] = named[label]
        obj = Object(pos[0].read_bytes())
        frame = obj.frame(pos[1], pos[2])
        r['object_frame'] = {k: frame[k].hex() if isinstance(frame[k], bytes) else frame[k] for k in FIELDS}
        print(label, r['object'], len(bytes.fromhex(r['raw'])),sha(bytes.fromhex(r['raw'])))
    return dict(roots=result, sections=units, objects=files)


if __name__ == '__main__':
    archive = extract(Path(sys.argv[1]), '*.rcgu.o.rcgu.o', ARCHIVE)
    stored = extract(Path(sys.argv[2]), '*.rcgu.o.rcgu.o', STORED)
    data = (json.dumps(dict(archive=archive,stored=stored),sort_keys=True,indent=1)+'\n').encode()
    Path(sys.argv[3]).write_bytes(data)
    print('objects.json',len(data),sha(data))

    correct = extract(Path(sys.argv[1]), '*.rcgu.o.rcgu.o', {
        'vector': (1902, ('9any_inner','VecVisitor','SystemTxWire')),
        'binary': (649, ('SeqDeserializer','VecVisitor','SystemTxWire')),
        'array': (647, ('SeqAccess','VecVisitor','SystemTxWire')),
        'inner': (9443, ('9any_inner','9___Visitor','SystemTxWire')),
        'deserialize': (133, ('SystemTxWire','U8Deserializer','decode5Error')),
        'system': (133, ('SystemTxWire','9___Visitor','visit_u8','decode5Error')),
        'method': (25, ('SystemTxWire','9___Visitor','Expected3fmt'))
    }, nested=False)
    data = (json.dumps(correct,sort_keys=True,indent=1)+'\n').encode()
    Path(sys.argv[4]).write_bytes(data)
    print('system.json',len(data),sha(data))
