"""Static RE-010 reset-index wrapper comparison. Run at repository root."""
import csv
import hashlib
import io
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone
import elftools
from elftools.dwarf.callframe import CallFrameInfo, FDE
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PAIRS = {0x28cd7a0: 0x2761c40, 0x538cd30: 0x5490540, 0x5397b50: 0x54905d0}
HELPERS = {'prepare': 0x369b770, 'commit': 0x369b650}
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def compile_reset():
    compiler = ['rustc', '+1.95.0']
    print(subprocess.check_output(compiler + ['-V'], text=True).strip(),
          'capstone', capstone.__version__, 'pyelftools', elftools.__version__)
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        obj = Path(tmp) / 'reset.o'
        subprocess.run(compiler + ['--crate-type=lib', '--emit=obj', '-Copt-level=3',
                                   '-Cpanic=abort', str(HERE / 'reset.rs'), '-o', str(obj)], check=True)
        elf = ELFFile(io.BytesIO(obj.read_bytes()))
        body = elf.get_section_by_name('.text.reset').data()
        rela = elf.get_section_by_name('.rela.text.reset')
        symbols = elf.get_section(rela['sh_link'])
        fields = []
        for r in rela.iter_relocations():
            name = symbols.get_symbol(r['r_info_sym']).name
            require(r['r_info_type'] == 9 and r['r_addend'] == -4, 'expected GOTPCREL -4')
            fields.append((r['r_offset'], name))
        require([name for _, name in fields] == ['prepare', 'memcpy', 'commit'], 'call order')
        return body, fields


def resolve(elf):
    got = elf.get_section_by_name('.got')
    rela = elf.get_section_by_name('.rela.dyn')
    symbols = elf.get_section(rela['sh_link'])
    slots = {}
    for r in rela.iter_relocations():
        addr = r['r_offset']
        if not got['sh_addr'] <= addr < got['sh_addr'] + got['sh_size']:
            continue
        for name, target in HELPERS.items():
            if r['r_info_type'] == 8 and r['r_addend'] == target:
                slots.setdefault(name, []).append(addr)
        if r['r_info_type'] == 6 and symbols.get_symbol(r['r_info_sym']).name == 'memcpy':
            slots.setdefault('memcpy', []).append(addr)
    require(set(slots) == {*HELPERS, 'memcpy'} and all(len(v) == 1 for v in slots.values()),
            'ambiguous or missing dynamic binding')
    return {k: v[0] for k, v in slots.items()}


def extents(elf):
    # The index supplies only lookup offsets. Decode actual CIE/FDE records.
    section = elf.get_section_by_name('.eh_frame')
    frames = CallFrameInfo(io.BytesIO(section.data()), section['sh_size'], section['sh_addr'],
                           elf.get_dwarf_info().structs, for_eh_frame=True)
    wanted = {*PAIRS, *PAIRS.values(), *HELPERS.values()}
    sizes = {}
    with open('work/index/node-115-fde.tsv') as index:
        for row in csv.DictReader(index, delimiter='\t'):
            va = int(row['start_va'], 16)
            if va not in wanted:
                continue
            fde = frames._parse_entry_at(int(row['fde_va'], 16) - section['sh_addr'])
            require(isinstance(fde, FDE) and fde['initial_location'] == va and
                    fde['address_range'] == int(row['size']), 'FDE mismatch')
            sizes[va] = fde['address_range']
    require(sizes.keys() == wanted, 'missing FDE')
    return sizes


def decode(data, va):
    ins = list(MD.disasm(data, va))
    require(sum(i.size for i in ins) == len(data), 'incomplete decode')
    return ins


def consumers(data, start, dest):
    ins = decode(data, start)
    sites = [k for k, i in enumerate(ins) if i.bytes[0] == 0xe8 and i.operands[0].imm == dest]
    require(len(sites) == 2, 'vote xrefs')
    a, b = sites
    require(all(ins[k+1].bytes == b'\x3c\x11' for k in sites), 'consumer status')
    yes, no, jump = ins[a+2], ins[b+2], ins[b+3]
    require((yes.mnemonic, no.mnemonic, jump.mnemonic) == ('je', 'jne', 'jmp') and
            yes.operands[0].imm == jump.operands[0].imm and
            yes.operands[0].imm in {i.address for i in ins} and
            no.operands[0].imm == ins[a+3].address, 'divergent status continuations')
    print(f'vote {start:#x} calls {ins[a].address:#x},{ins[b].address:#x} -> {dest:#x}',
          f'success={yes.operands[0].imm:#x} error={no.operands[0].imm:#x}')
    return ins[a+1].address + 1 - start


def compare(actual, predicted):
    require(actual == predicted, 'placed bytes')


def reject(fn, reason, *args):
    try:
        fn(*args)
    except ValueError as err:
        require(str(err) == reason, 'unexpected rejection')
        print('rejected mutation:', reason)
        return
    raise ValueError('accepted corruption')


def main():
    raw = Path('artifacts/node/115/hl-node').read_bytes()
    require(hashlib.sha256(raw).hexdigest() == SHA, 'wrong node')
    print('RE-010 #3919 node115', SHA)
    elf = ELFFile(io.BytesIO(raw))
    body, fields = compile_reset()
    sizes = extents(elf)
    slots = resolve(elf)
    text = elf.get_section_by_name('.text')

    def read(va):
        offset = va - text['sh_addr']
        require(0 <= offset <= text['sh_size'] - sizes[va], 'outside text')
        pos = text['sh_offset'] + offset
        return raw[pos:pos+sizes[va]]

    for name, addr in HELPERS.items():
        print(name, hex(addr), 'FDE bytes', sizes[addr])
    for offset, name in fields:
        print(f'GOTPCREL +{offset:#x} {name} -> {slots[name]:#x}')
    for caller, va in PAIRS.items():
        predicted = bytearray(body)
        for offset, name in fields:
            struct.pack_into('<i', predicted, offset, slots[name] - (va + offset + 4))
        vote = read(caller)
        status = consumers(vote, caller, va)
        actual = read(va)
        compare(actual, predicted)
        ins = decode(actual, va)
        calls = [i for i in ins if i.mnemonic == 'call']
        require([(i.address + i.size - va - 4, i.address + i.size + i.disp) for i in calls]
                == [(o, slots[n]) for o, n in fields], 'call binding')
        branch, = [i for i in ins if i.group(capstone.CS_GRP_JUMP)]
        require(branch.mnemonic == 'je' and calls[0].address < branch.address < calls[1].address
                and branch.operands[0].imm == ins[ins.index(calls[2])+2].address
                and ins[-1].mnemonic == 'ret', 'error bypass')
        print(f'{va:#x} bytes={len(actual)} placed differences=0 unplaced differences='
              f'{sum(a != b for a, b in zip(actual, body))} sha256={hashlib.sha256(actual).hexdigest()}')
        if caller == min(PAIRS):
            bad = bytearray(actual)
            offset = fields[0][0]
            struct.pack_into('<i', bad, offset, slots['commit'] - (va + offset + 4))
            reject(compare, 'placed bytes', bad, predicted)
            bad = bytearray(vote)
            bad[status] ^= 1
            reject(consumers, 'consumer status', bad, caller, va)


if __name__ == '__main__':
    main()
