"""Static #115 Storage reference and registry replay. Run at the repository root."""
import argparse
from collections import Counter
import json
from pathlib import Path
import struct
import sys

import capstone
from capstone.x86 import X86_OP_MEM, X86_REG_RIP
from extract import digest, encode, require, validate, values
from layout import predict

sys.dont_write_bytecode = True
sys.path.insert(0, 'research/work-items/RE-009-i3910-storage-integration')
from edges import Elf, Registry, bp

PACKET = Path(__file__).resolve().parent
PREFIX = 'research/work-items/' + PACKET.name + '/'
NODE = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
ANCHORS = {
    'after_spawn': 0x4326d0, 'before_quantity': 0x433a2e,
    'before_bytecode': 0x43588b, 'after_bytecode': 0x435910,
    'before_pool': 0x43ca47, 'before_height': 0x7d2256, 'after_marker': 0x7d22a4,
}
USERS = (0x1692ca0, 0x1696b10, 0x2a191e0, 0x38dcca0, 0x3c29210, 0x44681e0)
SITES = {
    0x6443d58: 'spawn', 0x6443d70: 'resume', 0x64879d0: 'quantity',
    0x646ec98: 'bytecode', 0x63fc108: 'publication', 0x648b880: 'height',
}
ROLES = {
    'spawn': ('foundation', None, 'Blocking task and resume file name'),
    'quantity': ('foundation', 'vendored-crates', 'ruint serialization file name'),
    'bytecode': ('storage', 'vendored-crates', 'revm-bytecode original slice file name'),
    'publication': ('foundation', None, 'File publication module name'),
    'height': ('storage', None, 'Restore checkpoint height file name'),
}


def reject(f):
    try:
        f()
    except ValueError:
        return
    raise ValueError('negative control was accepted')


def placement(elf, registry, compiler):
    anchors = {}
    for name, va in ANCHORS.items():
        state, n, _, fields = registry.object(va)
        require(state == 'equal' and not fields and elf.section(va) == '.rodata', name)
        row = registry.objects[va]
        anchors[name] = {k: row[k] for k in ('id', 'address', 'size', 'target_body_sha256')}
    # The *preceding* string is shared outside Storage. Derive its extent
    # from its own pointing records, independently of any disputed pointer.
    prev = anchors['before_pool']
    a = prev['address'] + prev['size']
    slots = sorted(x for x, v in elf.dyn.items() if v == (8, a))
    sizes = {int.from_bytes(elf.read(x+8, 8), 'little') for x in slots}
    require(len(sizes) == 1, 'intervening length')
    n, = sizes
    text = elf.read(a, n+1)
    require(text.index(0) == n and text.endswith(b'.rs\0'), 'intervening terminator')
    gap = dict(start=a, length=n, sha256=digest(text), relative_slots=len(slots))
    marker = compiler['marker']
    start = anchors['after_marker']['address'] - len(marker)
    require(elf.read(start, len(marker)) == marker, 'independent marker')
    right = dict(start=start, size=len(marker), sha256=digest(marker))
    lengths = {k: len(v) for k, v in compiler.items()}
    positions = predict(anchors, lengths, gap, right)
    reject(lambda: predict(anchors, lengths, dict(gap, relative_slots=83), right))
    reject(lambda: predict(anchors, lengths, gap, dict(right, start=start+1)))
    return positions, dict(anchors=anchors, preceding_file=gap, following_marker=right)


def decoded_users(elf, registry):
    code, refs = [], []
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    for root in USERS:
        state, n, component, masked, same = registry.function(root)
        require((state, component, masked, same) == ('equal', 'storage', 0, n), 'first-party caller')
        body = elf.read(root, n)
        code.append(dict(start=root, size=n, id=registry.code[root]['id'], sha256=digest(body)))
        ip = root
        for ins in decoder.disasm(body, root):
            require(ip == ins.address, 'instruction gap')
            ip += ins.size
            for arg in ins.operands:
                if arg.type != X86_OP_MEM or arg.mem.base != X86_REG_RIP:
                    continue
                dst = ip + arg.mem.disp
                if dst not in SITES:
                    continue
                require(ins.mnemonic == 'lea' and ins.disp_size == 4 and
                        ins.disp_offset + 4 == ins.size, 'RIP-relative reference')
                instruction = bytes(ins.bytes)

                def check(raw):
                    require(ip + struct.unpack('<i', raw[-4:])[0] == dst, 'wrong displacement')

                check(instruction)
                reject(lambda: check(instruction[:-4] + bytes([instruction[-4] ^ 1]) + instruction[-3:]))
                refs.append(dict(start=root, ip=ins.address, instruction=instruction.hex(),
                                 field=ip-4, descriptor=dst))
        require(ip == root+n, 'short decode')
    require(len(refs) == 9 and {r['descriptor'] for r in refs} == set(SITES), 'reference coverage')
    return code, refs


def descriptors(elf, registry, proof, predicted):
    rows = []
    for va, name in SITES.items():
        state, size, component, slots = registry.object(va)
        expected = bytes.fromhex(proof['primary']['entries'][name]['descriptor_hex'])
        require(elf.section(va) == '.data.rel.ro' and (state, size, slots) ==
                ('equal', len(expected), [va]), 'descriptor')
        target = elf.read(va, size)
        key = 'spawn' if name == 'resume' else name
        dest = predicted[key]

        def check(data, rel):
            require(rel == (8, dest) and data[:16] == expected[:16], 'location pointer or size')
            if key == 'publication':
                require(data[16:] == struct.pack('<II', 256, 23) and data[16:] != expected[16:],
                        'publication position')
            else:
                require(data == expected, 'compiler descriptor layout')

        check(target, elf.dyn[va])
        reject(lambda: check(target, (8, dest+1)))
        reject(lambda: check(target, (1, dest)))
        reject(lambda: check(target[:8] + bytes([target[8] ^ 1]) + target[9:], elf.dyn[va]))
        rows.append(dict(address=va, record_id=registry.objects[va]['id'], component=component,
                         role=name, bytes_hex=target.hex(), compiler_equal=target == expected,
                         addend=dest, kind=8, width=8))
    return rows


def compare(elf, va, expected, size):
    require(elf.section(va) == '.rodata' and len(expected) == size, 'incorrect extent')
    target = elf.read(va, size)
    result = bp.compare_data(expected, target, [], elf.dyn, va)
    require(result['raw_equal'] and result['relocation_bytes'] == 0, 'different data')
    return result


def evidence(elf, registry):
    raw = (PACKET / 'compiler.json').read_bytes()
    proof = json.loads(raw)
    evidence = validate(proof)
    altered = values(proof, 'control')
    positions, layout = placement(elf, registry, evidence)
    code, refs = decoded_users(elf, registry)
    sites = descriptors(elf, registry, proof, positions)
    packed = bytearray()
    rows = []
    counts = Counter(v[1] for v in elf.dyn.values() if v[0] == 8)
    for name, va in sorted(positions.items(), key=lambda pair: pair[1]):
        value = evidence[name]
        size = len(value)
        result = compare(elf, va, value, size)
        for j in range(size):
            mutant = value[:j] + bytes([value[j] ^ 1]) + value[j+1:]
            reject(lambda: compare(elf, va, mutant, size))
        for delta in (-1, 1):
            reject(lambda: compare(elf, va+delta, value, size))
        reject(lambda: compare(elf, va, value[:-1], size))
        if name in ('quantity', 'bytecode'):
            reject(lambda: compare(elf, va, altered[name], len(altered[name])))
        if name in ('spawn', 'publication'):
            other = 'spawn' if name == 'publication' else 'publication'
            reject(lambda: compare(elf, va, evidence[other], size))
        require(counts[va] > 0, 'unreferenced')
        rows.append(dict(key=name, address=va, size=size, logical=proof['primary']['entries'][name]['logical'],
                         offset=len(packed), sha256=digest(value), relative_slots=counts[va],
                         comparison=result))
        packed.extend(value)
        print(f"{name:12} {va:#x} {size:3} raw equal B, {counts[va]:2} RELATIVE slots")
    require(len(rows) == 5 and len(packed) == 187, 'scope')
    controls = {'leaf_byte_flips': len(packed), 'shifted': 2*len(rows), 'truncated': len(rows),
                'displacements': len(refs), 'wrong_kind': len(sites), 'wrong_addend': len(sites),
                'wrong_length': len(sites), 'base_swaps': 2, 'vendor_versions': 2, 'layout': 2}
    report = dict(node115_sha256=NODE, compiler_sha256=digest(raw), layout=layout,
                  users=code, instructions=refs, descriptors=sites, data=rows, controls=controls)
    print('Compared', len(packed), 'B,', sum(r['size'] for r in code), 'caller bytes,',
          len(refs), 'LEAs,', len(sites), 'descriptors and', sum(controls.values()), 'rejections')
    return report, bytes(packed)


def additions(report, blob):
    delta = {'windows': [], 'data_windows': [], 'evidence_sha256': {
        PREFIX + 'compiled.bin': digest(blob), PREFIX + 'records.json': digest(encode(report))}}
    for entry in report['data']:
        name, va, n = (entry[k] for k in ('key', 'address', 'size'))
        component, dependency, label = ROLES[name]
        basis = ('Whole .rodata.str1.1 element including compiler NUL and a separate Location length'
                 if name != 'height' else 'Whole .rodata input section and Rust str length from a 16-byte descriptor')
        row = dict(id=f'node115-storage-fp-path-{va:x}', target='node115', component=component,
                   address=va, size=n, section='.rodata', label=label, relocations=None,
                   source_kind='rustc 1.95.0 Linux x86-64 object selected by Rust data relocation',
                   boundary_basis=basis, target_body_sha256=entry['sha256'], evidence=PREFIX + 'records.json',
                   source=dict(path=PREFIX + 'compiled.bin', encoding='binary', offset=entry['offset'],
                               length=n, body_sha256=entry['sha256']))
        if dependency:
            row['dependency'] = dependency
        delta['data_windows'].append(row)
    return delta


def check_registry(registry, delta):
    present = 0
    for row in delta['data_windows']:
        a, b = row['address'], row['address'] + row['size']
        for start, item in registry.objects.items():
            if item.get('id') == row['id']:
                require(item == row, 'same id with different data')
                require(registry.object(start)[0] == 'equal', 'registered mismatch')
                present += 1
            else:
                require(start >= b or start+item['size'] <= a, 'overlap with ' + str(item.get('id')))
        require(all(root >= b or entry['end'] <= a for root, entry in registry.code.items()), 'code overlap')
    print('Registry', len(registry.code), 'code and', len(registry.objects), 'data entries including pointer arrays,',
          present, 'already present, zero conflicts')


def main():
    ap = argparse.ArgumentParser(allow_abbrev=False, description=__doc__)
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--additions', type=Path)
    args = ap.parse_args()
    elf = Elf()
    require(digest(elf.file.data) == NODE, 'wrong artifact')
    registry = Registry(elf)
    report, packed = evidence(elf, registry)
    delta = additions(report, packed)
    check_registry(registry, delta)
    if args.write:
        (PACKET / 'compiled.bin').write_bytes(packed)
        (PACKET / 'records.json').write_bytes(encode(report))
    require((PACKET / 'compiled.bin').read_bytes() == packed and
            (PACKET / 'records.json').read_bytes() == encode(report), 'evidence drift')
    if args.additions:
        args.additions.write_bytes(encode(delta))
    print('PASS', delta['evidence_sha256'])


if __name__ == '__main__':
    main()
