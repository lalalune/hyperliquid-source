"""Static RE-002 replay. Run from repository root with the pinned crate archive."""
import hashlib
import io
import json
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'tools')
from fde_extents import fde_extents

P = Path(__file__).resolve().parent
W = P.parent
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
ARCHIVE = 'd69eab57e8d2663efa5c63135b2af4f396d66424f88954c21104125ab6b3e6bc'
ROOT = '/home/ubuntu/hl/code_Mainnet/z_vendor/ark-bn254'
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def check(ok, msg):
    if not ok:
        raise ValueError(msg)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def compile_probe():
    archive = Path(sys.argv[1]).read_bytes()
    check(digest(archive) == ARCHIVE, 'crate digest')
    print('ark-bn254 0.5.0', ARCHIVE)
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        t = Path(tmp)
        (t/'src/fields').mkdir(parents=True)
        for name in ('Cargo.toml', 'Cargo.lock'):
            shutil.copy(P/name, t)
        shutil.copy(P/'probe.rs', t/'src/lib.rs')
        with tarfile.open(fileobj=io.BytesIO(archive)) as tf:
            for field in ('fq', 'fr'):
                path = f'src/fields/{field}.rs'
                data = tf.extractfile('ark-bn254-0.5.0/'+path).read()
                (t/path).write_bytes(data)
                print(path, digest(data))
        subprocess.run(['cargo', '+1.95.0', 'rustc', '--locked', '--offline', '-j2',
                        '--release', '--lib', '--target-dir', 'target', '--',
                        '--emit=obj', '--remap-path-prefix=src='+ROOT+'/src'],
                       cwd=t, check=True)
        obj, = (t/'target/release/deps').glob('bnprobe*.o')
        return ELFFile(io.BytesIO(obj.read_bytes()))


def immediates(ins):
    return {i.operands[1].imm % (1 << 64) for i in ins if i.mnemonic == 'movabs'}


def reference(obj, field):
    # Follow both relocation levels in the independently compiled object.
    name = '.text.'+field+'_assign'
    syms = obj.get_section_by_name('.symtab')
    loc, panic = obj.get_section_by_name('.rela'+name).iter_relocations()
    check((loc['r_info_type'], panic['r_info_type']) == (2, 9) and
          syms.get_symbol(panic['r_info_sym']).name.endswith('panic_const_add_overflow'),
          'object relocation types or panic symbol')
    section = obj.get_section(syms.get_symbol(loc['r_info_sym'])['st_shndx'])
    pointer, = obj.get_section_by_name('.rela'+section.name).iter_relocations()
    check(pointer['r_info_type'] == 1 and pointer['r_offset'] == 0, 'location pointer')
    strings = obj.get_section(syms.get_symbol(pointer['r_info_sym'])['st_shndx'])
    path = strings.data()[pointer['r_addend']:].split(b'\0', 1)[0]
    check(path == f'{ROOT}/src/fields/{field}.rs'.encode(), 'remap')
    check(struct.unpack('<QQII', section.data()) == (0, 64, 3, 10), 'derive coordinates')
    body = obj.get_section_by_name(name).data()
    return path, section.data(), immediates(MD.disasm(body, 0))


def cfg(body, start):
    code = {i.address: i for i in MD.disasm(body, start)}
    check(sum(i.size for i in code.values()) == len(body), 'partial decode')
    todo, seen = [start], set()
    while todo:
        pc = todo.pop()
        if pc in seen or not start <= pc < start+len(body):
            continue
        i = code[pc]
        seen.add(pc)
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            todo.append(i.operands[0].imm)
        if i.mnemonic not in ('jmp', 'ret', 'ud2', 'int3'):
            todo.append(pc+i.size)
    return {pc: code[pc] for pc in sorted(seen)}


def verify_location(actual, expected):
    check(actual == expected, 'location mismatch')


def main():
    d = Path('artifacts/node/115/hl-node').read_bytes()
    check(digest(d) == SHA, 'node digest')
    print('RE-002 #115', SHA)
    elf = ELFFile(io.BytesIO(d))
    text = elf.get_section_by_name('.text')
    base, code = text['sh_addr'], text.data()
    rel = {va: add for va, info, add in struct.iter_unpack(
        '<QQq', elf.get_section_by_name('.rela.dyn').data()) if info == 8}
    check(rel[0x64df520] == 0x1681da0, 'panic GOT')
    bounds = {r['start']: r['end'] for r in fde_extents(d)[1] if r['section'] == '.text'}
    inv = json.loads((W/'RE-002-node115-vendor-inventory/inventory.json').read_text())
    row, = [r for r in inv['vendored'] if r['directory'] == 'ark-bn254']
    facts = json.loads((W/'RE-002-build-provenance/provenance-115.json').read_text())['facts']
    fact, = [r for r in facts if r['key'] == 'crate.z_vendor_dir'
             and r['value']['dir'] == 'ark-bn254']
    check(row['version_in_path'] is fact['value']['version_in_path'] is None and
          row['source_files'] == ['src/fields/fq.rs', 'src/fields/fr.rs'] and
          fact['evidence']['occurrences'] == d.count(b'z_vendor/ark-bn254/') == 2 and
          int(fact['evidence']['file_offset'], 16) == d.index(b'z_vendor/ark-bn254/'),
          'inventory/provenance')
    obj = compile_probe()
    refs = {f: reference(obj, f) for f in ('fq', 'fr')}
    slots = {}
    for field, (path, record, values) in refs.items():
        check(d.count(path+b'\0') == 1, 'path count')
        offset = d.index(path)
        ro = elf.get_section_by_name('.rodata')
        va = offset-ro['sh_offset']+ro['sh_addr']
        check(ro['sh_addr'] <= va < ro['sh_addr']+ro['sh_size'], 'path section')
        unique = values - refs['fr' if field == 'fq' else 'fq'][2]
        print(field, hex(va), 'probe-only-vs-other', *map(hex, sorted(unique)))
        for slot, add in rel.items():
            if add == va:
                pos, = elf.address_offsets(slot, 24)
                actual = d[pos:pos+24]
                verify_location(actual, record)
                slots[slot] = field, unique
    check(len(slots) == 8, 'location count')
    bad = bytearray(actual)
    bad[16] ^= 1
    try:
        verify_location(bad, record)
    except ValueError as err:
        print('corrupt target line 3->2 rejected:', err)
    else:
        raise ValueError('corrupt line accepted')

    linked = {}
    for packet in ('ark-ec', 'revm-pairing'):
        folder = W/f'RE-002-node115-{packet}-link'
        blob = (folder/'linked-code.bin').read_bytes()
        for r in json.loads((folder/'linked-comparison.json').read_text())['records']:
            start = int(r['id'].split('-')[-1], 16)
            linked[start] = blob[r['offset']:r['offset']+r['length']]
    roots = set()
    branches = 0
    for m in re.finditer(b'\x48\x8d\x3d', code):
        pc = base+m.start()
        slot = pc+7+struct.unpack_from('<i', code, m.start()+3)[0]
        if slot not in slots:
            continue
        field, unique = slots.pop(slot)
        start, = [x for x in linked if x <= pc < bounds[x]]
        body = code[start-base:bounds[start]-base]
        ins = cfg(body, start)
        edges = [i.address for i in ins.values() if i.mnemonic == 'jb'
                 and i.operands[0].imm == pc]
        check(edges and ins[pc].mnemonic == 'lea', 'branch destination')
        call = ins[pc+7]
        if call.bytes == bytes.fromhex('4c8b742408'):
            call = ins[call.address+5]
        check(call.bytes[:2] == b'\xff\x15' and
              call.address+6+call.disp == 0x64df520, 'panic call')
        hits = immediates(ins.values()) & unique
        check(len(hits) >= 3, 'field fingerprint')
        print(field, hex(start), len(body), 'constants', *map(hex, sorted(hits)),
              'jb', *map(hex, edges), 'lea', hex(pc), hex(slot), 'call', hex(call.address))
        check(body == linked[start], 'prior linked comparison')
        roots.add(start)
        branches += len(edges)
    check(not slots and len(roots) == 8 and branches == 29, 'xref totals')
    print('linked bytes', sum(len(linked[x]) for x in roots), 'jb', branches,
          'GOT 0x64df520 -> 0x1681da0')
    probe = obj.get_section_by_name('.text.fq_mul').data()
    target = linked[0x5beaa10]
    check(len(probe) == len(target), 'probe size changed')
    diffs = [i for i, (x, y) in enumerate(zip(probe, target)) if x != y]
    print('unlinked fq_mul vs 0x5beaa10', len(probe), 'raw mismatches', len(diffs),
          'first', hex(diffs[0]), 'probe sha256', digest(probe))

    # E8 is a prefilter only. Require a reachable instruction from the FDE entry.
    import bisect
    starts = sorted(bounds)
    calls = {}
    for m in re.finditer(b'\xe8', code[:-4]):
        pc = base+m.start()
        dest = pc+5+struct.unpack_from('<i', code, m.start()+1)[0]
        if dest in roots:
            start = starts[bisect.bisect_right(starts, pc)-1]
            if pc < bounds[start]:
                calls.setdefault(start, []).append((pc, dest))
    count = 0
    for start, pairs in sorted(calls.items()):
        ins = cfg(code[start-base:bounds[start]-base], start)
        for pc, dest in pairs:
            check(ins[pc].mnemonic == 'call' and ins[pc].operands[0].imm == dest, 'E8')
        print(hex(start), *[f'{pc:#x}->{dest:#x}' for pc, dest in pairs])
        count += len(pairs)
    print('direct calls', count, 'caller FDEs', len(calls))
    check(count == 86 and len(calls) == 17, 'direct calls')


if __name__ == '__main__':
    main()
