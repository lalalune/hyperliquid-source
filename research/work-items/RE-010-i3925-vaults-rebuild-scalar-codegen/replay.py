#!/usr/bin/env python3
"""Static compiler/ELF comparison; executes only rustc, never captured code."""
import copy
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys

import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
WORK = ROOT / 'work/worker30/codegen'
PIN = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SOURCE = ROOT / 'src/node115-vault-redistribution/lib.rs'
START, END = 0x44ad9e0, 0x44ae31f
LITERALS = {0x2e: (0x4599a0, '0000000080842e41'),
            0x56: (0x459920, '48afbc9af2d77a3e'),
            0x92: (0x459ba0, '1656e79eaf03d23c'),
            0xa8: (0x459010, '000000000000f07f')}


def sha(b):
    return hashlib.sha256(b).hexdigest()


def require(ok, message):
    if not ok:
        raise ValueError(message)


def decode(b, address):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    result = list(decoder.disasm(b, address))
    require(sum(i.size for i in result) == len(b), 'incomplete decode')
    return result


def rows(b, address):
    return [[hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str] for i in decode(b, address)]


def va(elf, address, count):
    for s in elf.iter_sections():
        if s['sh_type'] != 'SHT_NOBITS' and s['sh_addr'] <= address and address + count <= s['sh_addr'] + s['sh_size']:
            at = address - s['sh_addr']
            return s.data()[at:at + count]
    raise ValueError('unmapped VA ' + hex(address))


def object_record(data):
    elf = ELFFile(io.BytesIO(data))
    symbols = elf.get_section_by_name('.symtab')
    matches = [s for s in symbols.iter_symbols() if 'reweight_value' in s.name and s['st_info']['type'] == 'STT_FUNC']
    require(len(matches) == 1, 'one complete kernel symbol')
    symbol = matches[0]
    secindex = symbol['st_shndx']
    section = elf.get_section(secindex)
    require(symbol['st_value'] == 0 and symbol['st_size'] == section['sh_size'], 'whole function section')
    relocs = []
    for relsec in elf.iter_sections():
        if relsec['sh_type'] != 'SHT_RELA' or relsec['sh_info'] != secindex:
            continue
        table = elf.get_section(relsec['sh_link'])
        for r in relsec.iter_relocations():
            s = table.get_symbol(r['r_info_sym'])
            constsec = elf.get_section(s['st_shndx'])
            relocs.append({'offset': r['r_offset'], 'type': r['r_info_type'],
                           'addend': r['r_addend'], 'symbol': s.name,
                           'section': constsec.name, 'symbol_value': s['st_value'],
                           'literal': constsec.data()[s['st_value']:s['st_value'] + 8].hex()})
    return section.data(), relocs, symbol.name


def check_compiler(body, relocs):
    instructions = decode(body, 0)
    ins = {i.address: (i.mnemonic, i.op_str) for i in instructions}
    require(len(body) == 184, 'complete compiler extent')
    require(not any(i.mnemonic.startswith('call') for i in instructions), 'no compiler helper calls')
    require(not any(i.mnemonic.startswith(('vfm', 'fmadd')) for i in instructions), 'no fused arithmetic')
    # This protects actual arithmetic, selected branch, strict threshold and
    # positivity-based final range optimization, independently of body digests.
    facts = {0x1a: ('add', 'rdi, rsi'), 0x1d: ('cmovo', 'rdi, rcx'),
             0x26: ('cmovg', 'rax, rdi'), 0x32: ('divsd', 'xmm1, xmm2'),
             0x36: ('mulsd', 'xmm1, xmm0'), 0x3c: ('je', '0x4e'),
             0x46: ('divsd', 'xmm0, xmm2'), 0x4a: ('addsd', 'xmm1, xmm0'),
             0x5e: ('ja', '0xb2'), 0x68: ('divsd', 'xmm3, xmm2'),
             0x8b: ('setg', 'al'), 0x9a: ('ja', '0xb2'),
             0xa0: ('divsd', 'xmm1, xmm3'), 0xb0: ('je', '0xb3'),
             0xb3: ('xorpd', 'xmm0, xmm0')}
    for at, expected in facts.items():
        require(ins.get(at) == expected, 'compiler arithmetic/CFG at ' + hex(at))
    require(len(relocs) == 4, 'four data relocations')
    for r in relocs:
        require(r['offset'] in LITERALS, 'known relocation operand')
        require(r['type'] == 2 and r['addend'] == -4, 'PC32 relocation and -4 addend')
        require(r['literal'] == LITERALS[r['offset']][1], 'compiler constant bytes')
        owners = [i for i in instructions if i.address + i.disp_offset == r['offset'] and i.size - i.disp_offset == 4]
        require(len(owners) == 1, 'relocation belongs to decoded disp32')
        require(any(o.type == X86_OP_MEM and o.mem.base == X86_REG_RIP for o in owners[0].operands), 'RIP-relative data operand')
    return len(facts)


def check_target_guard(body):
    ins = {i.address: (i.mnemonic, i.op_str) for i in decode(body, 0x44adff4)}
    for at, expected in {0x44ae009: ('ja', '0x44ae04b'),
                         0x44ae02a: ('setg', 'al'),
                         0x44ae02f: ('jne', '0x44ae04b'),
                         0x44ae031: ('divsd', 'xmm0, qword ptr [rsp + 0x70]'),
                         0x44ae03f: ('jne', '0x44ae045'),
                         0x44ae041: ('xorpd', 'xmm0, xmm0')}.items():
        require(ins.get(at) == expected, 'target guard at ' + hex(at))


def rejected(action):
    try:
        action()
    except ValueError:
        return True
    raise ValueError('corruption was not rejected')


def main():
    WORK.mkdir(parents=True, exist_ok=True)
    target_data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    require(sha(target_data) == PIN, 'target digest')
    target = ELFFile(io.BytesIO(target_data))
    version = subprocess.check_output(['rustc', '--version', '--verbose'], text=True)
    require('release: 1.95.0\n' in version and 'host: x86_64-unknown-linux-gnu\n' in version, 'pinned Linux compiler')
    objects = []
    command = ['rustc', '--edition=2021', '--crate-name', 'node115_vault_redistribution',
               '--crate-type', 'lib', '-C', 'opt-level=3', '-C', 'codegen-units=1', '--emit=obj',
               'src/node115-vault-redistribution/lib.rs']
    for name in ('kernel-a.o', 'kernel-b.o'):
        out = WORK / name
        subprocess.run(command + ['-o', str(out)], cwd=ROOT, check=True)
        objects.append(out.read_bytes())
    require(objects[0] == objects[1], 'repeat builds exact object equality')
    body, relocs, symbol = object_record(objects[0])
    fact_count = check_compiler(body, relocs)
    # Actual FDE decode, not seed/index proximity or a guessed end address.
    fdes = [e for e in target.get_dwarf_info().EH_CFI_entries() if isinstance(e, FDE) and e['initial_location'] == START]
    require(len(fdes) == 1 and START + fdes[0]['address_range'] == END, 'native enclosing FDE')
    native = va(target, START, END - START)
    guard = va(target, 0x44adff4, 0x44ae04b - 0x44adff4)
    check_target_guard(guard)
    literal_records = []
    for r in relocs:
        address, expected = LITERALS[r['offset']]
        require(va(target, address, 8).hex() == expected, 'target literal bytes')
        literal_records.append(dict(r, target_va=hex(address)))
    literal_xrefs = []
    for i in decode(native, START):
        for o in i.operands:
            if o.type == X86_OP_MEM and o.mem.base == X86_REG_RIP:
                address = i.address + i.size + o.mem.disp
                if address in {v[0] for v in LITERALS.values()}:
                    literal_xrefs.append({'instruction': hex(i.address), 'literal': hex(address),
                                          'bytes': i.bytes.hex(), 'operand': i.op_str})
    require({x['instruction']: x['literal'] for x in literal_xrefs} == {
        '0x44add1d': '0x4599a0', '0x44add39': '0x4599a0', '0x44ade47': '0x4599a0',
        '0x44adece': '0x459010', '0x44adee3': '0x459ba0',
        '0x44adffd': '0x459920', '0x44ae037': '0x459010'}, 'native literal xrefs')
    # All direct calls and RIP-indirect call slots in the complete enclosing FDE.
    relative = {}
    for sec in target.iter_sections():
        if sec['sh_type'] == 'SHT_RELA':
            for r in sec.iter_relocations():
                if r['r_info_type'] == 8:
                    relative[r['r_offset']] = r['r_addend']
    calls = []
    for i in decode(native, START):
        if i.mnemonic != 'call':
            continue
        o = i.operands[0]
        call = {'va': hex(i.address), 'bytes': i.bytes.hex(), 'operand': i.op_str}
        if o.type == X86_OP_IMM:
            call['target'] = hex(o.imm)
        elif o.type == X86_OP_MEM and o.mem.base == X86_REG_RIP:
            slot = i.address + i.size + o.mem.disp
            call['slot'] = hex(slot)
            call['relative_target'] = hex(relative[slot]) if slot in relative else None
        else:
            call['unresolved_register_call'] = True
        calls.append(call)
    controls = []
    for at, replacement, label in [(0x1f, 0x41, 'cmovo-to-cmovno'),
                                    (0x3c, 0x75, 'selected-branch-inversion'),
                                    (0x5e, 0x73, 'strict-to-inclusive-floor'),
                                    (0xb0, 0x75, 'quotient-branch-inversion')]:
        changed = bytearray(body)
        changed[at] = replacement
        controls.append({'name': label, 'rejected': rejected(lambda: check_compiler(bytes(changed), relocs))})
    for offset in LITERALS:
        changed = copy.deepcopy(relocs)
        r = next(r for r in changed if r['offset'] == offset)
        r['literal'] = ('01' if r['literal'][:2] != '01' else '02') + r['literal'][2:]
        controls.append({'name': 'literal-' + hex(offset), 'rejected': rejected(lambda: check_compiler(body, changed))})
    changed = copy.deepcopy(relocs)
    changed[0]['addend'] = 0
    controls.append({'name': 'relocation-addend', 'rejected': rejected(lambda: check_compiler(body, changed))})
    changed = bytearray(guard)
    changed[0x44ae009 - 0x44adff4] = 0x73
    controls.append({'name': 'native-floor-inclusive', 'rejected': rejected(lambda: check_target_guard(bytes(changed)))})
    windows = []
    for start, end in [(0x44add10, 0x44add41), (0x3dda373, 0x3dda398),
                       (0x44ade42, 0x44ade57), (0x44adff4, 0x44ae04b)]:
        b = va(target, start, end - start)
        windows.append({'start': hex(start), 'end': hex(end), 'sha256': sha(b), 'rows': rows(b, start)})
    result = {'target_sha256': PIN, 'source_sha256': sha(SOURCE.read_bytes()),
              'compiler': version.splitlines(), 'command': command,
              'object_sha256': sha(objects[0]), 'two_builds_equal': True,
              'compiler_symbol': symbol, 'compiler_length': len(body),
              'compiler_body_sha256': sha(body), 'compiler_rows': rows(body, 0),
              'compiler_semantic_checks': fact_count, 'relocations': literal_records,
              'compiler_calls': [], 'target_fde': [hex(START), hex(END)],
              'target_fde_length': len(native), 'target_fde_sha256': sha(native),
              'raw_equal': body == native, 'comparison': 'extent-mismatch; scalar projection versus complete enclosing function',
              'normalization_masks': [], 'identity_credit_bytes': 0,
              'target_calls': calls, 'target_literal_xrefs': literal_xrefs, 'target_windows': windows, 'controls': controls}
    serialized = json.dumps(result, indent=2) + '\n'
    if '--write' in sys.argv:
        (HERE / 'comparison.json').write_text(serialized, encoding="utf-8")
        (HERE / 'compiler-object.bin').write_bytes(objects[0])
    else:
        require((HERE / 'comparison.json').read_text(encoding="utf-8") == serialized, 'retained comparison reproduction')
        require((HERE / 'compiler-object.bin').read_bytes() == objects[0], 'retained compiler object reproduction')
    print(json.dumps({'compiler_bytes': len(body), 'target_fde_bytes': len(native),
                      'raw_equal': body == native, 'constant_relocations': len(relocs),
                      'native_call_sites': len(calls), 'controls_rejected': len(controls),
                      'two_builds_equal': True, 'identity_credit_bytes': 0}, sort_keys=True))


if __name__ == '__main__':
    main()
