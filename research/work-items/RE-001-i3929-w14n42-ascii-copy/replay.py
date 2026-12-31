#!/usr/bin/env python3
"""Static #115 recovery; never loads or executes target instructions."""
import hashlib
import io
import json
from pathlib import Path
import sys
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x2ef4190, 0x2ef428f

def require(ok, label):
    if not ok:
        raise AssertionError(label)

def analyze(code):
    ins = list(Cs(CS_ARCH_X86, CS_MODE_64).disasm(code, START))
    require(sum(i.size for i in ins) == END - START, 'complete decode')
    rows = {i.address: (i.mnemonic, i.op_str) for i in ins}
    expected = {
        0x2ef41ad: ('call', '0x2f04a70'),
        0x2ef41b6: ('cmp', 'rax, 2'),
        0x2ef41ba: ('je', '0x2ef421d'),
        0x2ef41bc: ('cmp', 'eax, 1'),
        0x2ef41bf: ('jne', '0x2ef421d'),
        0x2ef41cd: ('jae', '0x2ef424c'),
        0x2ef41d3: ('imul', 'rcx, rdi, 0x68'),
        0x2ef41d7: ('mov', 'rsi, qword ptr [rax + rcx + 0x28]'),
        0x2ef41e1: ('mov', 'r14, qword ptr [rax + rcx + 0x20]'),
        0x2ef41f0: ('movzx', 'ecx, byte ptr [r14 + rax]'),
        0x2ef41f5: ('lea', 'edx, [rcx - 0x20]'),
        0x2ef41f8: ('cmp', 'dl, 0x5f'),
        0x2ef41fb: ('setb', 'dl'),
        0x2ef41fe: ('cmp', 'cl, 9'),
        0x2ef4201: ('sete', 'cl'),
        0x2ef4204: ('or', 'cl, dl'),
        0x2ef4206: ('je', '0x2ef421d'),
        0x2ef420e: ('jne', '0x2ef41f0'),
        0x2ef4213: ('jns', '0x2ef4259'),
        0x2ef421d: ('movabs', 'rax, 0x8000000000000000'),
        0x2ef4227: ('mov', 'qword ptr [rbx], rax'),
        0x2ef4239: ('mov', 'r15d, 1'),
        0x2ef423f: ('mov', 'qword ptr [rbx], rsi'),
        0x2ef4242: ('mov', 'qword ptr [rbx + 8], r15'),
        0x2ef4246: ('mov', 'qword ptr [rbx + 0x10], rsi'),
    }
    for va, pair in expected.items():
        require(rows.get(va) == pair, f'instruction {va:#x}')
    for i in ins:
        if i.mnemonic.startswith('j'):
            require(int(i.op_str, 16) in rows, 'branch lands on decoded instruction')
    return [[hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str] for i in ins]

def main():
    rec = json.loads((HERE / 'records.json').read_text())
    raw = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    require(hashlib.sha256(raw).hexdigest() == DIGEST == rec['target_sha256'], 'target identity')
    elf = ELFFile(io.BytesIO(raw))
    fdes = [(x['initial_location'], x['initial_location'] + x['address_range'])
            for x in elf.get_dwarf_info().EH_CFI_entries() if isinstance(x, FDE)]
    require((START, END) in fdes, 'exact FDE')
    require(not any(a < END and START < b and (a,b) != (START,END) for a,b in fdes), 'overlapping FDE')
    sec = elf.get_section_by_name('.text')
    off = sec['sh_offset'] + START - sec['sh_addr']
    require(off == rec['file_offset'], 'file mapping')
    require((0x2ed92e0, 0x2ed93f5) in fdes, 'caller FDE')
    caller_off = sec['sh_offset'] + 0x2ed92f3 - sec['sh_addr']
    require(raw[caller_off:caller_off+20].hex() == '488d153a8b76fd4889e7b90c000000e889ae0100', 'content-type call setup')
    ro = elf.get_section_by_name('.rodata')
    literal_off = ro['sh_offset'] + 0x641e34 - ro['sh_addr']
    require(raw[literal_off:literal_off+12] == b'content-type', 'header literal')
    code = raw[off:off+END-START]
    require(code.hex() == rec['bytes_hex'], 'full body bytes')
    decoded = analyze(code)
    require(decoded == rec['instructions'], 'complete instruction record')
    relas = {r['r_offset']: r['r_addend'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_info_type'] == 8}
    require({hex(a): relas.get(a) for a in (0x64df498,0x64df620,0x64df480,0x64df508)} == rec['relative_helpers'], 'helper relocations')
    reloc_section = elf.get_section_by_name('.rela.dyn')
    symbols = elf.get_section(reloc_section['sh_link'])
    copies = [r for r in reloc_section.iter_relocations() if r['r_offset'] == 0x64df508]
    require(len(copies) == 1 and copies[0]['r_info_type'] == 6 and symbols.get_symbol(copies[0]['r_info_sym']).name == 'memcpy', 'copy symbol relocation')
    sys.path.insert(0,str(ROOT/'tools'))
    import byte_progress
    reg = byte_progress.load_registry(ROOT)
    overlaps = [w['id'] for w in reg['windows'] if w.get('target') == 'node115' and w['start'] < END and START < w['end']]
    require(not overlaps, f'new registry overlap needs review: {overlaps}')
    # Exhaustive evaluation of decoded low-byte subtraction / unsigned compare.
    accepted = [c for c in range(256) if ((c - 0x20) & 255) < 0x5f or c == 9]
    require(accepted == [9] + list(range(32,127)), 'byte predicate')
    controls = 0
    for va in (0x2ef41f7,0x2ef41fa,0x2ef4200,0x2ef41d6,0x2ef4226):
        altered = bytearray(code); altered[va-START] ^= 1
        try:
            analyze(bytes(altered))
        except AssertionError:
            controls += 1
        else:
            raise AssertionError(f'mutation accepted {va:#x}')
    require(controls == 5,'controls')
    print(f'PASS #115 exact FDE {START:#x}..{END:#x}: 255 bytes, {len(decoded)} instructions; registry overlaps=0', flush=True)
    print('PASS 256/256 byte cases: tab and 0x20..0x7e accepted; 160 rejected; controls=5/5 rejected', flush=True)
    print('Ownership unresolved: Info API bracketed candidate versus assets residual classification. No gate or identity credit.', flush=True)

if __name__ == '__main__':
    main()
