#!/usr/bin/env python3
"""Static #115 replay and execution of independently authored Rust tests only."""
import bisect
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import tempfile
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

P = Path(__file__).resolve().parent
ROOT = P.parents[2]
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TARGET = ROOT / 'artifacts/node/115/hl-node'
md = Cs(CS_ARCH_X86, CS_MODE_64)

def require(ok, msg):
    if not ok:
        raise AssertionError(msg)

def read_va(elf, va, size):
    for section in elf.iter_sections():
        start = section['sh_addr']
        if start <= va and va + size <= start + section['sh_size'] and section['sh_type'] != 'SHT_NOBITS':
            return section.data()[va-start:va-start+size]
    raise AssertionError(f'unmapped VA {va:x}')

def call_sites(elf, extents, target):
    section = elf.get_section_by_name('.text')
    data, base = section.data(), section['sh_addr']
    starts = sorted(extents)
    found = []
    for opcode in [b'\xe8', b'\xe9']:
        pos = 0
        while True:
            pos = data.find(opcode, pos)
            if pos < 0:
                break
            if pos + 5 <= len(data) and base + pos + 5 + struct.unpack_from('<i', data, pos+1)[0] == target:
                a = starts[bisect.bisect_right(starts, base+pos)-1]
                instructions = md.disasm(read_va(elf, a, extents[a]-a), a)
                if any(i.address == base+pos and i.mnemonic in ('call','jmp') for i in instructions):
                    found.append((a, base+pos))
            pos += 1
    return sorted(found)

def normalized(code):
    require(len(code) == 91, 'complete extent changed')
    b = bytearray(code)
    for offset in [35, 60]:
        b[offset:offset+4] = b'\0'*4
    return bytes(b)

def target_contract(code):
    require(len(code) == 91, 'extent')
    for at, opcode, dest in [(34,0xe8,0x57cf860),(59,0xe9,0x5184a30)]:
        require(code[at] == opcode, 'branch opcode')
        require(0x4e0dbf0 + at + 5 + struct.unpack_from('<i',code,at+1)[0] == dest, 'helper destination')

# Every packet file is authenticated independently of crate/registry hashes.
for line in (P/'MANIFEST.sha256').read_text().splitlines():
    digest, name = line.split('  ',1)
    require(hashlib.sha256((P/name).read_bytes()).hexdigest() == digest, f'packet digest: {name}')
data = TARGET.read_bytes()
require(hashlib.sha256(data).hexdigest() == SHA, 'artifact #115 digest')
elf = ELFFile(io.BytesIO(data))
extents = {x['initial_location']: x['initial_location']+x['address_range']
           for x in elf.get_dwarf_info().EH_CFI_entries() if isinstance(x,FDE)}
records = json.loads((P/'target-records.json').read_text())
require(records['sha256'] == SHA, 'record identity')
for r in records['functions']:
    a,z = int(r['start'],16),int(r['end'],16)
    require(extents.get(a) == z, f'FDE {a:x}')
    require(read_va(elf,a,z-a).hex() == r['hex'], f'body {a:x}')
    decoded = list(md.disasm(bytes.fromhex(r['hex']),a))
    require(decoded[-1].address+decoded[-1].size == z, f'complete decode {a:x}')
require(call_sites(elf,extents,0x4e0dbf0) == [(0x4d95850,0x4d95c6b)], 'wrapper direct callers')
require(call_sites(elf,extents,0x4d95850) == [(0x52d4c90,0x52d4f24),(0x5679120,0x5679462)], 'state writer direct callers')
print('5 complete FDE/body records and direct caller sets verified', flush=True)
# Data coordinates and caller-owned struct offsets, not neighbourhood attribution.
for address,value in [(0x9166ba,b'p'),(0x916814,b'm'),(0x9160e4,b'l'),(0x916815,b'L'),
                      (0x916816,b'M'),(0x916817,b'b'),(0x9166b7,b'c'),(0x9160e0,b's'),
                      (0x916818,b't'),(0x929573,b'ac'),(0x91e53f,b'n'),(0x91e568,b't')]:
    require(read_va(elf,address,len(value)) == value, 'state field key')
body = read_va(elf,0x4e0dbf0,91)
target_contract(body)
work = ROOT/'work'
work.mkdir(exist_ok=True)
with tempfile.TemporaryDirectory(prefix='counter-field-',dir=work) as temp:
    temp = Path(temp)
    obj = temp/'candidate.o'
    command = ['rustc','+1.95.0','--edition=2024','-C','opt-level=3','-C','panic=abort',
               '-C','relocation-model=static','--crate-type=lib','--emit=obj',str(P/'candidate.rs'),'-o',str(obj)]
    subprocess.run(command,check=True)
    print(subprocess.check_output(['rustc','+1.95.0','--version'],text=True).strip(), flush=True)
    compiled = ELFFile(io.BytesIO(obj.read_bytes()))
    section = compiled.get_section_by_name('.text.counter_field')
    code = section.data()
    relsec = compiled.get_section_by_name('.rela.text.counter_field')
    symbols = compiled.get_section(relsec['sh_link'])
    rels = [(r['r_offset'],r['r_info_type'],r['r_addend'],symbols.get_symbol(r['r_info_sym']).name) for r in relsec.iter_relocations()]
    require(rels == [(35,4,-4,'emit_key'),(60,4,-4,'emit_value')], 'exact relocation contracts')
    require(normalized(code) == normalized(body), 'native comparison')
    print('complete native comparison: target=91 candidate=91; raw unequal; only PLT32 operands [35:39],[60:64] normalized', flush=True)
    print('target sha256='+hashlib.sha256(body).hexdigest(), flush=True)
    print('candidate sha256='+hashlib.sha256(code).hexdigest(), flush=True)
    print('normalized sha256='+hashlib.sha256(normalized(code)).hexdigest(), flush=True)
    print(subprocess.check_output(['objdump','-dr','-Mintel',str(obj)],text=True).replace(str(obj),'<candidate.o>'), flush=True)
    # Every unmasked byte must affect the comparison; every target displacement byte
    # must affect the separately enforced helper-routing contract.
    rejected = 0
    masked = set(range(35,39)) | set(range(60,64))
    for i in range(91):
        corrupt = bytearray(body); corrupt[i] ^= 1
        if i in masked:
            try: target_contract(corrupt)
            except AssertionError: rejected += 1
            else: raise AssertionError('routing corruption accepted')
        else:
            require(normalized(corrupt) != normalized(code), 'opcode corruption accepted')
            rejected += 1
    for corrupt in [body[:-1],body+b'\xcc']:
        try: normalized(corrupt)
        except AssertionError: rejected += 1
        else: raise AssertionError('extent corruption accepted')
    print(f'{rejected} corruption controls rejected (91 byte mutations, 2 extent mutations)', flush=True)
    testbin=temp/'candidate-tests'
    subprocess.run(['rustc','+1.95.0','--edition=2024','-C','opt-level=3','--test',str(P/'candidate.rs'),'-o',str(testbin)],check=True)
    subprocess.run([str(testbin),'--nocapture'],check=True)
print('PASS: static replay; only independently authored test executable ran', flush=True)
