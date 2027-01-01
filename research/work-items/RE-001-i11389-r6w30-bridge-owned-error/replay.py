#!/usr/bin/env python3
"""Offline full-body comparison; never executes the captured ELF."""
import hashlib, io, json, pathlib, struct, subprocess, tempfile
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE
P = pathlib.Path(__file__).resolve().parent
ROOT = P.parents[2]
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
STARTS = [0x18be120, 0x3046740, 0x4892290]
SLOTS = [0x64df6e8, 0x64df480, 0x64df508, 0x64df498]
OFFSETS = [31, 50, 73, 150]
MASK = {j for i in OFFSETS for j in range(i,i+4)}
def require(ok):
    if not ok: raise ValueError('evidence mismatch')
class Elf:
    def __init__(self, path):
        self.raw = path.read_bytes()
        self.elf = ELFFile(io.BytesIO(self.raw))
        self.fdes = {(e['initial_location'], e['address_range']) for e in self.elf.get_dwarf_info().EH_CFI_entries() if isinstance(e,FDE)}
    def read(self, addr, size):
        require(size >= 0)
        for s in self.elf.iter_sections():
            base = s['sh_addr']
            if base <= addr and addr + size <= base+s['sh_size'] and s['sh_type'] != 'SHT_NOBITS':
                return s.data()[addr-base:addr-base+size]
        raise ValueError('unmapped')
    def reloc(self, slot):
        for sec in self.elf.iter_sections():
            if sec['sh_type'] == 'SHT_RELA':
                for r in sec.iter_relocations():
                    if r['r_offset'] == slot:
                        syms = self.elf.get_section(sec['sh_link'])
                        return {'type': r['r_info_type'], 'addend': r['r_addend'], 'symbol': syms.get_symbol(r['r_info_sym']).name}
        raise ValueError('missing relocation')
def compare(a,b):
    require(len(a)==len(b)==154)
    require(all(x==y for i,(x,y) in enumerate(zip(a,b)) if i not in MASK))
def rejects(fn):
    try: fn()
    except ValueError: return 1
    raise AssertionError('control escaped')
target = Elf(ROOT/'artifacts/node/115/hl-node')
require(hashlib.sha256(target.raw).hexdigest()==DIGEST)
versions = subprocess.check_output(['rustc','--version'], text=True).strip()
require(versions.startswith('rustc 1.95.0 '))
rows=[]
callers=[]
for caller, dest in zip([0x264a960,0x3809440,0x5891f90], STARTS):
    require((caller,114) in target.fdes)
    raw=target.read(caller,114)
    require(raw[100]==0xe8)
    require(caller+105+struct.unpack_from("<i",raw,101)[0]==dest)
    callers.append({"address":hex(caller),"length":114,"sha256":hashlib.sha256(raw).hexdigest(),"call_offset":100,"destination":hex(dest)})
with tempfile.TemporaryDirectory(dir=P) as tmp:
    tmp=pathlib.Path(tmp)
    builds=[]
    for i in range(2):
        dest=tmp/f'probe{i}'
        subprocess.run(['rustc','--edition=2021','-C','opt-level=3','-C','codegen-units=1','-C','lto=thin','-C','link-arg=-Wl,--export-dynamic-symbol=construct',str(P/'constructor.rs'),'-o',str(dest)],check=True)
        elf=Elf(dest)
        sym=next(s for s in elf.elf.get_section_by_name('.symtab').iter_symbols() if s.name=='construct')
        va,size=sym['st_value'],sym['st_size']
        require((va,size) in elf.fdes)
        body=elf.read(va,size)
        builds.append(body)
        if i==0:
            source_slots=[]
            for off in OFFSETS:
                slot=va+off+4+struct.unpack_from('<i',body,off)[0]
                source_slots.append({'offset':off,'relocation':elf.reloc(slot)})
    require(builds[0]==builds[1])
    source=builds[0]
    controls=0
    for addr in STARTS:
        require((addr,154) in target.fdes)
        body=target.read(addr,154)
        compare(source,body)
        calls=[]
        for off, expected in zip(OFFSETS,SLOTS):
            require(body[off-2:off]==b'\xff\x15')
            slot=addr+off+4+struct.unpack_from('<i',body,off)[0]
            require(slot==expected)
            calls.append({'offset':off,'slot':hex(slot),'relocation':target.reloc(slot)})
            damaged=bytearray(body); damaged[off]^=1
            controls+=rejects(lambda: require(addr+off+4+struct.unpack_from('<i',damaged,off)[0]==expected))
        rows.append({'address':hex(addr),'length':154,'target_hex':body.hex(),'raw_equal':sum(x==y for x,y in zip(source,body)), 'normalized_equal':154,'calls':calls})
        for i in range(154):
            if i not in MASK:
                damaged=bytearray(body); damaged[i]^=1
                controls+=rejects(lambda:compare(source,damaged))
        controls+=rejects(lambda:compare(source,body[:-1]))
        controls+=rejects(lambda:compare(source,body+b'\xcc'))
        controls+=rejects(lambda:require((addr+1,153) in target.fdes))
    test=tmp/'tests'
    subprocess.run(['rustc','--edition=2021','--test',str(P/'constructor.rs'),'-o',str(test)],check=True)
    subprocess.run([str(test)],check=True)
result={'target_sha256':DIGEST,'rustc':versions,'source_hex':source.hex(),'source_calls':source_slots,'bridge_callers':callers,'comparisons':rows,'corruption_controls':controls,'two_builds_equal':True}
print(json.dumps(result,indent=2, sort_keys=True))
