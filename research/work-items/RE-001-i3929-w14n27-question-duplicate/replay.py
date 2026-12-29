#!/usr/bin/env python3
"""Static #115 duplicate-question recovery. No captured code is executed."""
import hashlib
import io
import json
from pathlib import Path
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
RANGES = [(0x3c098e0, 0x3c09aed), (0x451ef20, 0x451f053),
          (0x3dc21d0, 0x3dc2357), (0x2c5fa80, 0x2c607db),
          (0x55db650, 0x55dc2a2), (0x55dc2b0, 0x55dcf02)]

def require(ok, message):
    if not ok:
        raise AssertionError(message)

def digest(b):
    return hashlib.sha256(b).hexdigest()

def read_va(elf, va, size):
    for s in elf.iter_segments():
        if s['p_type'] == 'PT_LOAD' and s['p_vaddr'] <= va and va + size <= s['p_vaddr'] + s['p_filesz']:
            elf.stream.seek(s['p_offset'] + va - s['p_vaddr'])
            return elf.stream.read(size)
    raise AssertionError('unmapped virtual address')

def decode(body, start):
    ins = list(Cs(CS_ARCH_X86, CS_MODE_64).disasm(body, start))
    require(sum(i.size for i in ins) == len(body), 'incomplete decode')
    return {hex(i.address): [i.bytes.hex(), i.mnemonic, i.op_str] for i in ins}

def extract(elf):
    fdes = {}
    for ent in elf.get_dwarf_info().EH_CFI_entries():
        if isinstance(ent, FDE) and any(ent['initial_location'] == a for a,b in RANGES):
            fdes[ent['initial_location']] = [ent['initial_location'], ent['address_range'], ent.offset]
    bodies = []
    for a,b in RANGES:
        require(a in fdes and fdes[a][1] == b-a, 'actual FDE extent mismatch')
        body = read_va(elf,a,b-a)
        bodies.append({'start':a,'end':b,'fde':fdes[a], 'sha256':digest(body),'instructions':decode(body,a)})
    slots = {0x64e7e38,0x64df9f8,0x64df620,0x6493b30}
    rels=[]
    for r in elf.get_section_by_name('.rela.dyn').iter_relocations():
        if r['r_offset'] in slots:
            sym=elf.get_section_by_name('.dynsym').get_symbol(r['r_info_sym']).name if r['r_info_sym'] else ''
            rels.append([r['r_offset'],r['r_info_type'],r['r_addend'],sym])
    pathptr=next(r[2] for r in rels if r[0]==0x6493b30)
    return {'bodies':bodies,'relocations':rels,
            'literal':read_va(elf,0x7bb37a,18).decode(),
            'source_location':{'path':read_va(elf,pathptr,57).decode(),
                               'line':int.from_bytes(read_va(elf,0x6493b40,4),'little'),
                               'column':int.from_bytes(read_va(elf,0x6493b44,4),'little')}}

def semantic_checks(records):
    ins=records['bodies'][0]['instructions']
    # Instruction-level obligations are independent of the frozen body hashes.
    expected={
        0x3c09918:('mov','rbx, qword ptr [rsi + 0xe0]'),
        0x3c0991f:('mov','r14, qword ptr [rsi + 0xe8]'),
        0x3c09926:('imul','rdx, r14, 0x78'),
        0x3c09935:('call','0x451ef20'),
        0x3c099c3:('call','0x37c4aa0'),
        0x3c099ce:('je','0x3c09a8f'),
        0x3c099e2:('cmp','rax, qword ptr [rbx + 0x70]'),
        0x3c099fb:('call','0x47172c0'),
        0x3c09a0b:('call','0x3ed2b10'),
        0x3c09a12:('je','0x3c099c0'),
        0x3c09a17:('jae','0x3c09ab8'),
        0x3c09a1d:('imul','r15, rdx, 0x78'),
        0x3c09a21:('cmp','qword ptr [rbx + r15 + 0x10], r12'),
        0x3c09a26:('jne','0x3c099c0'),
        0x3c09a3f:('jne','0x3c099c0'),
        0x3c09a4a:('cmp','qword ptr [r15 + 0x28], rax'),
        0x3c09a4e:('jne','0x3c099c0'),
        0x3c09a6a:('jne','0x3c099c0'),
        0x3c09a75:('mov','word ptr [rbx], 0x191'),
        0x3c09a85:('mov','qword ptr [rbx + 0x10], 0x12'),
        0x3c09a94:('mov','word ptr [rbx], 0x1a2'),
        0x3c09a9e:('call','0x392f8e0'),
        0x3c09ada:('call','0x392f8e0'),
        0x3c09ae2:('call','0x63f0a50')}
    for va,pair in expected.items():
        require(tuple(ins[hex(va)][1:])==pair, f'semantic obligation {hex(va)}')
    require(records['literal']=='duplicate question','diagnostic changed')
    require([0x64e7e38,8,0x3c098e0,''] in records['relocations'],'incoming relocation changed')
    require([0x64df9f8,6,0,'bcmp'] in records['relocations'],'byte comparison symbol changed')
    for caller,site in zip(records['bodies'][3:], [0x2c5ff4b,0x55dbb22,0x55dc782]):
        row=caller['instructions'][hex(site)]
        require(row[1]=='call','caller instruction boundary')
        raw=bytes.fromhex(row[0])
        require(raw[:2]==b'\xff\x15' and site+6+int.from_bytes(raw[2:],'little',signed=True)==0x64e7e38,'caller slot')

def windows():
    doc=json.loads((ROOT/'research/byte-windows.json').read_text(encoding="utf-8"))
    yield from doc['windows']
    for shard in doc['shards']:
        path=shard if isinstance(shard,str) else shard['path']
        d=json.loads((ROOT/path).read_text(encoding="utf-8"))
        yield from d['windows'] if isinstance(d,dict) else d

def main():
    lines=(HERE/'MANIFEST.sha256').read_text(encoding="utf-8").splitlines()
    require({line.split('  ',1)[1] for line in lines} == {p.name for p in HERE.iterdir() if p.is_file() and p.name != 'MANIFEST.sha256'}, 'incomplete manifest')
    for line in lines:
        h,name=line.split('  ',1)
        require(digest((HERE/name).read_bytes())==h,'packet digest '+name)
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes()
    require(digest(data)==SHA,'target identity')
    elf=ELFFile(io.BytesIO(data))
    require(elf['e_machine']=='EM_X86_64','architecture')
    got=extract(elf)
    want=json.loads((HERE/'records.json').read_text(encoding="utf-8"))
    require(got==want,'focused record drift')
    semantic_checks(got)
    overlaps=[w['id'] for w in windows() if w['start']<0x3c09aed and 0x3c098e0<w['end']]
    require(not overlaps,'primary function now registered: '+str(overlaps))
    comps=json.loads((ROOT/'research/components.json').read_text(encoding="utf-8"))['components']
    owners=[c['id'] for c in comps if 'src/node115-risk-question-entry' in c.get('implementation_paths',[])]
    require(owners==['risk'],'question component ownership changed')
    # Controls mutate the in-memory observations only, never the target or registry.
    import copy
    controls=0
    def reject(mutator, check=semantic_checks):
        nonlocal controls
        d=copy.deepcopy(got);mutator(d)
        try:check(d)
        except AssertionError:controls+=1;return
        raise AssertionError('mutation accepted')
    for site in (0x3c09a26,0x3c09a3f,0x3c09a4e,0x3c09a6a,0x3c09a17):
        reject(lambda d,s=site:d['bodies'][0]['instructions'][hex(s)].__setitem__(1,'je' if s!=0x3c09a17 else 'ja'))
    reject(lambda d:d.__setitem__('literal','duplicate outcome'))
    reject(lambda d:d['relocations'].clear())
    reject(lambda d:d['bodies'][3]['instructions']['0x2c5ff4b'].__setitem__(0,'ff1500000000'))
    reject(lambda d:d['bodies'][0]['fde'].__setitem__(1,524),lambda d:require(d==want,'extent corruption'))
    body=read_va(elf,0x3c098e0,525)
    for i in range(len(body)):
        changed=bytearray(body);changed[i]^=1
        require(digest(changed)!=got['bodies'][0]['sha256'],'byte mutation accepted')
    print(f'PASS: #115 full identity; 6 actual FDEs; 525-byte primary function; current risk ownership; no registered primary overlap; {controls} structural controls and 525 byte mutations rejected.')
    print('Static evidence only. Ownership regression remains a separate failing gate; no implementation or equivalence credit.')

if __name__=='__main__':main()
