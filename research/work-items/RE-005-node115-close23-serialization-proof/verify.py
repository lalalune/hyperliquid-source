"""Offline RE-005 #3907. Run from the repository root."""
import csv
import hashlib
import json
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

ROOT = Path('research/work-items')
PEER = ROOT / 'RE-005-ser-a-greeting-records'
CENSUS = ROOT / 'RE-002-node115-thinlto-wave2-census'
NODE = Path('artifacts/node/115/hl-node')
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TRIPLE = 0x2a01300
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def require(ok, why):
    if not ok:
        raise ValueError(why)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def instructions(start, code):
    ins = list(md.disasm(code, start))
    starts = {i.address for i in ins}
    require(sum(i.size for i in ins) == len(code), 'decode')
    for i in ins:
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type != cs.CS_OP_IMM:
            require(start == 0x2cd6de0 and i.address == 0x2cd6e1e and i.op_str == 'rcx', 'dispatch')
        elif i.group(cs.CS_GRP_JUMP):
            require(i.operands[0].type == cs.CS_OP_IMM and
                    i.operands[0].imm in starts, 'internal branch')
    return ins


def calls(start, code):
    return {i.address-start+1: i.operands[0].imm for i in instructions(start, code)
            if i.mnemonic == 'call' and i.bytes[0] == 0xe8}


def placement(peer, rows):
    # Bind exact peer symbols before looking at either callee's target body.
    triple, writer, grow = rows
    sites = calls(TRIPLE, peer)
    groups = []
    for symbol, count in [('.text.' + writer['function'], 6), (grow['function'], 3)]:
        offsets = [r['offset'] for r in triple['relocations']
                   if r['symbol'] == symbol and (r['kind'], r['addend']) == (4, -4)]
        require(len(offsets) == count, 'peer count')
        targets = {sites[o] for o in offsets}
        require(len(targets) == 1, 'peer disagreement')
        groups.append(targets.pop())
    require(len(sites) == 9, 'extra call')
    return groups


def compile_writer(out, writer, grow):
    source = (PEER / 'harness/probe.rs').read_bytes()
    require(digest(source) == '7dbbbc38752d9d9fa76d8d2ff9a38441b53070940f70f2478a05198d13ade8b5', 'source')
    # Build the existing MIT definitions as a library without main or global allocator.
    lib = out / 'c23.rs'
    lib.write_bytes(b''.join(source.splitlines(True)[3:]).split(b'fn main()')[0])
    obj = out / 'c23.o'
    subprocess.run(['rustc', '+1.95.0', '--edition=2021', '--crate-type=lib', '-O',
                    '-Coverflow-checks=yes', '-Ccodegen-units=1', '--emit=obj', lib, '-o', obj],
                   check=True)
    with obj.open('rb') as f:
        elf = ELFFile(f)
        idx, = [j for j, sec in enumerate(elf.iter_sections())
                if sec.name.startswith('.text.') and '18varint_u64_ordered' in sec.name]
        raw = elf.get_section(idx).data()
        rela, = [sec for sec in elf.iter_sections()
                 if sec['sh_type'] == 'SHT_RELA' and sec['sh_info'] == idx]
        offsets = []
        for r in rela.iter_relocations():
            symbol = elf.get_section(rela['sh_link']).get_symbol(r['r_info_sym'])
            section = elf.get_section(symbol['st_shndx']).name
            require('7reserve21do_reserve_and_handle' in section and
                    (symbol['st_value'], r['r_info_type'], r['r_addend']) == (0, 4, -4), 'ELF binding')
            offsets.append(r['r_offset'])
        require(len(offsets) == 7 and set(calls(writer, raw)) == set(offsets), 'call sites')
        print('ELF R_X86_64_PLT32 addend=-4', section, offsets)
    script = out / 'layout.ld'
    script.write_text('PHDRS { code PT_LOAD FLAGS(5); } SECTIONS {\n'
                      f' .grow {grow:#x} : {{ *(.text.unlikely.*do_reserve_and_handle*) }} :code\n'
                      f' .ordered {writer:#x} : {{ *(.text.*varint_u64_ordered*) }}\n'
                      '}\n')
    linked = out / 'sections.elf'
    # Only .ordered is compared. No undefined references in this section.
    subprocess.run(['ld', '--unresolved-symbols=ignore-all', '-T', script, '-o', linked, obj], check=True)
    with linked.open('rb') as f:
        elf = ELFFile(f)
        section = elf.get_section_by_name('.ordered')
        require(section['sh_addr'] == writer and elf.get_section_by_name('.grow')['sh_addr'] == grow,
                'link addresses')
        placed = section.data()
    for o in offsets:
        require(raw[o:o+4] == bytes(4) and
                placed[o:o+4] == struct.pack('<i', grow-4-(writer+o)), 'link arithmetic')
        print(f'{writer+o:#x} 00000000 -> {placed[o:o+4].hex()}')
    return raw, placed, offsets


def control(fn, reason):
    try:
        fn()
    except ValueError as err:
        require(str(err) == reason, 'unexpected rejection')
        print('rejected', reason)
    else:
        raise ValueError('control accepted')


def flip(data, offset):
    return data[:offset] + bytes([data[offset] ^ 1]) + data[offset+1:]


def main():
    image = NODE.read_bytes()
    require(digest(image) == SHA, 'target')
    print('RE-005 #3907 node115', SHA)
    for cmd in [['rustc', '+1.95.0', '-V'], ['ld', '--version']]:
        print(subprocess.check_output(cmd, text=True).splitlines()[0])
    with NODE.open('rb') as f:
        elf = ELFFile(f)
        text, eh = (elf.get_section_by_name(s) for s in ('.text', '.eh_frame'))
        delta = text['sh_offset'] - text['sh_addr']
        frame_delta = eh['sh_offset'] - eh['sh_addr']
    with open('work/index/node-115-fde.tsv') as f:
        frames = {int(r['start_va'], 16): int(r['fde_va'], 16)
                  for r in csv.DictReader(f, delimiter='\t')}

    def body(va, length):
        pos = frames[va]
        size, back, rel, extent = struct.unpack_from('<IIiI', image, pos+frame_delta)
        cie = pos+4-back
        require(size >= 12 and cie == 0xca6ed8 and pos+8+rel == va and extent == length, 'FDE')
        print(f'FDE {pos:#x} {va:#x} +{length}')
        return image[va+delta:va+delta+length]

    rows = json.loads((PEER / 'records.json').read_text())['records']
    peer = body(TRIPLE, 597)
    writer, grow = placement(peer, rows)
    print(f'triple -> writer {writer:#x} x6 reserve {grow:#x} x3')
    control(lambda: placement(flip(peer, min(calls(TRIPLE, peer))), rows), 'peer disagreement')
    reserve = body(grow, 142)
    helper = (ROOT / 'RE-002-node115-sort-reverse-link/linked-code.bin').read_bytes()[2354:2496]
    require(helper == reserve and list(calls(grow, reserve).values()) == [0x231dc90], 'reserve')
    print('linked reserve 142/142', digest(helper), 'direct finish_grow 0x231dc90')
    with tempfile.TemporaryDirectory(dir='work') as d:
        raw, placed, offsets = compile_writer(Path(d), writer, grow)
    prior = (CENSUS / 'bodies.bin').read_bytes()[187163:187843]
    rels = json.loads((CENSUS / 'census.json').read_text())['records'][343]['relocations']
    require(rels == [dict(offset=o, kind=4, width=4, addend=-4) for o in offsets], 'prior ELF')
    require(raw == prior == (PEER / 'bodies.bin').read_bytes()[597:1277], 'prior objects')
    require([r['offset'] for r in rows[1]['relocations'] if r['symbol'] == rows[2]['function']]
            == offsets, 'shared peer symbol')
    print('object', raw.hex())
    target = body(writer, 680)
    diffs = [j for j, (x, y) in enumerate(zip(raw, target)) if x != y]
    require(diffs == [o+i for o in offsets for i in range(4)], 'raw difference set')

    def compare(candidate):
        require(calls(writer, candidate) == dict.fromkeys(offsets, grow), 'reserve edge')
        require(placed == candidate, 'full body')

    compare(target)
    print('linked', placed.hex())
    print('652/680 -> 680/680 no masks', digest(placed))
    control(lambda: compare(flip(target, offsets[-1])), 'reserve edge')
    control(lambda: compare(flip(target, 14)), 'full body')
    for va, size in [(TRIPLE, 597), (0x2cd6de0, 1305), (0x2e37360, 372)]:
        code = body(va, size)
        sites = [hex(va+o-1) for o, dest in calls(va, code).items() if dest == writer]
        require(sites, 'consumer')
        print('consumer', hex(va), *sites)


if __name__ == '__main__':
    main()
