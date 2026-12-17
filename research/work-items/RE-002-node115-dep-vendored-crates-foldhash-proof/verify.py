"""Offline RE-002 #3929. Run from repository root with two pinned crate archives."""
import csv
import hashlib
import json
import platform
import struct
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
NODE = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PINS = {
    '0.1.5': 'd9c4f5dac5e15c24eb999c26181a6ca40b39fe946cbe4c263c7209467bc83af2',
    '0.2.0': '77ce24cb58228fbb8aa041425bb1050850ac19177686ea6e0f41a70416f56fdb',
}
ROOT = '/home/ubuntu/hl/code_Mainnet/z_vendor/foldhash'
NAME = (ROOT + '/src/lib.rs').encode()
LONG = 0x1770830
PANIC = 0x1681e40
CALLERS = (0x1452150, 0x24b6f80)
RUST = ['rustc', '+1.95.0']
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


def sha(data):
    return hashlib.sha256(data).hexdigest()


def one(items):
    item, = items
    return item


def read_target():
    inv = json.loads((PACKET.parent / 'RE-002-node115-vendor-inventory/inventory.json').read_text())
    facts = json.loads((PACKET.parent / 'RE-002-build-provenance/provenance-115.json').read_text())
    assert one(x for x in inv['vendored'] if x['directory'] == 'foldhash') == dict(
        crate='foldhash', directory='foldhash', source_files=['src/lib.rs'], version_in_path=None)
    assert any(x['key'] == 'crate.z_vendor_dir' and x['value'] ==
               dict(dir='foldhash', version_in_path=None) for x in facts['facts'])
    node = Path('artifacts/node/115/hl-node')
    assert sha(node.read_bytes()) == NODE == inv['target']['sha256']
    print('RE-002 #3929 node115', NODE)
    with node.open('rb') as f:
        elf = ELFFile(f)
        assert elf['e_machine'] == 'EM_X86_64'
        stamps = elf.get_section_by_name('.comment').data()
        assert b'rustc version 1.95.0 (59807616e 2026-04-14)' in stamps
        assert b'Linker: LLD 22.1.2 ' in stamps
        rel = {}
        for r in elf.get_section_by_name('.rela.dyn').iter_relocations():
            if r['r_info_type'] == 8:
                rel[r['r_offset']] = r['r_addend']
        ro = elf.get_section_by_name('.rodata')
        data = ro.data()
        assert data.count(b'foldhash') == data.count(NAME) == 1
        path = ro['sh_addr'] + data.index(NAME)
        loc = one(k for k, v in rel.items() if v == path)
        got = elf.get_section_by_name('.got')
        slots = [one(k for k, v in rel.items() if v == dest and
                     got['sh_addr'] <= k < got['sh_addr'] + got['sh_size'])
                 for dest in (PANIC, LONG)]
        dr = elf.get_section_by_name('.data.rel.ro')
        off = loc - dr['sh_addr']
        assert 0 <= off <= dr['sh_size'] - 24
        record = dr.data()[off+8:off+24]
        assert struct.unpack('<QII', record) == (len(NAME), 334, 55)
        print('path, location, panic GOT, long GOT', *map(hex, [path, loc, *slots]), record.hex())
        text = elf.get_section_by_name('.text')
        bodies = {}
        with open('work/index/node-115-fde.tsv') as index:
            for row in csv.DictReader(index, delimiter='\t'):
                a = int(row['start_va'], 16)
                if a not in (LONG, PANIC, *CALLERS):
                    continue
                # Check actual .eh_frame pcrel sdata4 initial location and range.
                va = int(row['fde_va'], 16)
                f.seek(one(elf.address_offsets(va)))
                size, back, delta, length = struct.unpack('<IIiI', f.read(16))
                assert size >= 12 and va + 4 - back == int(row['cie_va'], 16)
                assert va + 8 + delta == a and a + length == int(row['end_va'], 16)
                assert text['sh_addr'] <= a < a + length <= text['sh_addr'] + text['sh_size']
                f.seek(one(elf.address_offsets(a)))
                bodies[a] = f.read(length)
                print('FDE', hex(va), hex(a), length, sha(bodies[a]))
        panic = list(MD.disasm(bodies[PANIC], PANIC))
        msg = rip(panic[3])
        start = msg - ro['sh_addr']
        assert data[start:start+33] == b'attempt to subtract with overflow'
        assert panic[4].operands[1].imm == 67 and panic[-1].mnemonic == 'call'
        print('panic text', hex(msg), 'downstream', hex(rel[rip(panic[-1])]))
    return bodies, record, loc, slots


def rip(ins):
    mem = one(op.mem for op in ins.operands if op.type == capstone.CS_OP_MEM)
    assert mem.base == capstone.x86.X86_REG_RIP
    return ins.address + ins.size + mem.disp


def cfg(body, base):
    ins = {i.address: i for i in MD.disasm(body, base)}
    todo, seen = [base], set()
    while todo:
        addr = todo.pop()
        if addr in seen:
            continue
        seen.add(addr)
        i = ins[addr]
        if i.group(capstone.CS_GRP_JUMP):
            assert i.operands[0].type == capstone.CS_OP_IMM
            todo.append(i.operands[0].imm)
        if i.mnemonic not in ('jmp', 'ret') and addr != 0x17709b2:
            todo.append(addr + i.size)
    assert seen == ins.keys() and sum(i.size for i in ins.values()) == len(body)
    call = one(i for i in ins.values() if i.mnemonic == 'call')
    print('CFG', hex(base), len(seen), 'instructions, call', hex(call.address), hex(rip(call)))
    return ins, call


def relocations(elf, section):
    table = elf.get_section_by_name('.rela' + section.name)
    if table is None:
        return
    syms = elf.get_section(table['sh_link'])
    for r in table.iter_relocations():
        sym = syms.get_symbol(r['r_info_sym'])
        yield (r['r_offset'], r['r_info_type'], r['r_addend']), sym


def extract(obj, caller=False):
    with obj.open('rb') as f:
        elf = ELFFile(f)
        sym = one(s for s in elf.get_section_by_name('.symtab').iter_symbols()
                  if (s.name == 'hash_array' if caller else '15hash_bytes_long' in s.name)
                  and s['st_info']['type'] == 'STT_FUNC')
        sec = elf.get_section(sym['st_shndx'])
        assert sym['st_value'] == 0 and sym['st_size'] == sec['sh_size']
        body = sec.data()
        refs = list(relocations(elf, sec))
        if caller:
            (field, callee), = refs
            assert field == (117, 9, -4)
            return body, callee.name
        if not refs:
            return body, sym.name, None
        (pc, source), (got, panic) = refs
        assert pc[1:] == (2, -4) and got[1:] == (9, -4)
        assert panic.name.endswith('panic_const_sub_overflow')
        loc = elf.get_section(source['st_shndx'])
        assert source['st_value'] == 0 and loc['sh_size'] == 24
        (ptr, filename), = relocations(elf, loc)
        assert ptr[:2] == (0, 1)
        index = filename['st_value'] + ptr[2]
        assert elf.get_section(filename['st_shndx']).data()[index:index+len(NAME)] == NAME
        print('object', sym.name, len(body), sha(body), pc, got,
              struct.unpack('<QII', loc.data()[8:]))
        return body, sym.name, (pc[0], got[0], loc.data()[8:])


def link(body, start, bindings):
    result = bytearray(body)
    for offset, dest in bindings:
        assert body[offset:offset+4] == bytes(4)
        struct.pack_into('<i', result, offset, dest - start - offset - 4)
    return result


def compare(body, start, bindings, target):
    linked = link(body, start, bindings)
    assert linked == target
    for off, dest in bindings:
        broken = [(o, d + (o == off)) for o, d in bindings]
        assert link(body, start, broken) != target
    print('exact', hex(start), len(body), 'raw differing bytes',
          sum(x != y for x, y in zip(body, target)), 'shifted bindings rejected', len(bindings))


def replay(tmp, archives):
    bodies, record, loc, (panic, long_slot) = read_target()
    ins, call = cfg(bodies[LONG], LONG)
    assert rip(call) == panic and rip(ins[0x17709ab]) == loc
    assert ins[0x177084c].mnemonic == 'jb' and ins[0x177084c].operands[0].imm == 0x17709ab
    for addr in CALLERS:
        _, call = cfg(bodies[addr], addr)
        assert rip(call) == long_slot
    for (version, digest), archive in zip(PINS.items(), archives, strict=True):
        assert sha(Path(archive).read_bytes()) == digest
        print('archive', version, digest)
        with tarfile.open(archive) as tf:
            tf.extractall(tmp, filter='data')
        src = tmp / ('foldhash-' + version)
        flags = RUST + ['--edition=2021', '--crate-type=lib', '-Copt-level=3', '-Awarnings']
        lib = flags + ['--crate-name=foldhash', '--cfg', 'feature="std"',
                       '--remap-path-prefix', f'{src}={ROOT}', str(src / 'src/lib.rs')]
        obj = tmp / 'lib.o'
        rlib = tmp / 'libfoldhash.rlib'
        subprocess.run(lib + ['-Coverflow-checks=yes', f'--emit=obj={obj},link={rlib}'], check=True)
        body, name, (pc, got, metadata) = extract(obj)
        if version == '0.1.5':
            assert len(body) == 439 and metadata != record and len(body) != len(bodies[LONG])
            print('0.1.5 rejected by location and body size')
            continue
        assert (pc, got) == (382, 388) and metadata == record
        prior = PACKET.parent / 'RE-002-node115-vendor-overflow-census'
        row = json.loads((prior / 'census.json').read_text())['records'][95]
        assert row['candidate_versions'] == list(PINS)
        assert row['start'] == LONG and row['source_body_sha256'] == sha(body)
        assert row['target_body_sha256'] == sha(bodies[LONG])
        compare(body, LONG, [(pc, loc), (got, panic)], bodies[LONG])
        damaged = bytearray(bodies[LONG])
        damaged[0x177084c-LONG] ^= 1
        assert link(body, LONG, [(pc, loc), (got, panic)]) != damaged
        print('corrupt target jb condition rejected')
        subprocess.run(flags + ['-Coverflow-checks=yes', '--extern', f'foldhash={rlib}',
                                str(PACKET / 'caller.rs'), '--emit=obj', '-o', obj], check=True)
        caller, ref = extract(obj, True)
        assert ref == name
        for addr in CALLERS:
            compare(caller, addr, [(117, long_slot)], bodies[addr])
        subprocess.run(lib + ['-Coverflow-checks=no', '--emit=obj', '-o', obj], check=True)
        unchecked, _, info = extract(obj)
        assert len(unchecked) == 532 and info is None
        print('0.2.0 unchecked rejected', len(unchecked), 'bytes, no relocations')


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('assertions required')
    print('Python', platform.python_version(), 'Capstone', capstone.__version__,
          'pyelftools', elftools.__version__)
    print(subprocess.check_output(RUST + ['-V'], text=True).strip())
    with tempfile.TemporaryDirectory(dir='work') as scratch:
        replay(Path(scratch).resolve(), sys.argv[1:])
