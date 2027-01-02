"""Static #115 operand evidence. Reads the captured ELF only as data."""
import argparse

from pathlib import Path
import json
import sys

from source import HERE, NEW, OLD, TRACKERS, check, digest, previous, verify

WORK = Path('research/work-items')
sys.path.insert(0, str(WORK / 'RE-009-i3910-fieldtypes43'))
from image import TARGET, View, rip
from reader import shape

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
INPUTS = '7b15e7193a6b32cf293114444f6934d069360235ca996959917abc8d275e418c'
BASE = 'c295616751a1ad74f1c2441cd8f9eb0902e19035'


def inputs():
    raw = (HERE / 'INPUTS.sha256').read_bytes()
    check(TARGET == SHA and digest(raw) == INPUTS, 'provenance')
    for line in raw.decode().splitlines():
        expected, name = line.split('  ')
        check(digest(Path(name).read_bytes()) == expected, 'input '+name)


def instructions(v, p, rows):
    for off, expected in rows:
        v.check(p, p+off, expected)


def slot(v, root, off, index):
    base = rip(v.at(root, root+off))
    check(base is not None, 'jump table')
    return v.table(base+4*index, 1)[0]-4*index


def labels(v):
    exchange, acc = 0x2fd7260, 0x3127230
    instructions(v, exchange, [(1624, 'movsxd rax, dword ptr [r15 + rax*4]'),
                               (1628, 'add rax, r15'), (1631, 'jmp rax')])
    check(slot(v, exchange, 484, 36) == 0x2fd7d86, 'exchange field 36')
    v.edge(exchange, 0x2fd7dac, 0x3302c50)
    v.edge(0x3302c50, 0x3302c50+309, 0x3732520)
    v.edge(0x3732520, 0x3732520+283, acc)
    instructions(v, acc, [(679, 'movsxd rax, dword ptr [rcx + rax*4]'),
                          (683, 'add rax, rcx'), (686, 'jmp rax'), (972, 'cmp r12, 1'),
                          (6809, 'mov qword ptr [rsp + 0xe8], 9'),
                          (4497, 'mov qword ptr [rsp + 0x18], 9')])
    check(slot(v, acc, 672, 1) == acc+972, 'field 1')
    v.edge(acc, acc+976, acc+6794, 'je')
    for off in (6794, 4485):
        check(v.key(acc, acc+off, 'order_ntl') == 0x794e14, 'duplicate or missing key')
    instructions(v, acc, [(1012, 'cmp al, 9'), (1020, 'mov rax, qword ptr [rsp + 0x48]'),
                          (1025, 'mov qword ptr [rsp + 0x118], rax'), (1033, 'mov r12d, 1'),
                          (4983, 'cmp ebp, 1'), (5028, 'cmp al, 9'),
                          (5045, 'mov r13, qword ptr [rsp + 0xe8]')])
    v.edge(acc, acc+1014, 0x31284a6, 'jne')
    v.edge(acc, acc+4953, 0x64dfeb0)
    v.edge(acc, acc+5030, 0x31286b8, 'jne')
    vault = 0x1c46fa0
    v.edge(vault, vault+607, vault+5092, 'je')
    v.key(vault, vault+5095, 'b')
    for p, name, literal, child, sites in [
        (acc, 'Ntl', 0x7db4bb, 0x2f48650, [(985, 995, 1002), (5007, 4992, 5015)]),
        (vault, 'Ntl', 0x5f1876, 0x17d4770, [(613, 624, 631), (4269, 4259, 4277)]),
        (0x31a1270, 'UsdcNtl', 0x7db4cd, 0x2f59a60,
         [(565, 576, 583), (0x7c0, 0x7cb, 0x7d2), (0x848, 0x83e, 0x850), (0x879, 0x86f, 0x881)])]:
        for width, label, call in sites:
            v.check(p, p+width, 'mov ecx, '+str(len(name)))
            check(v.key(p, p+label, name) == literal, 'caller type')
            v.edge(p, p+call, child)


def relatives(v, entries):
    evidence = {}
    for p in entries:
        v.instructions(p)
    normalized, positions = shape(v, entries[0])
    reference = v.body[entries[0]]
    for p in entries:
        check(shape(v, p) == (normalized, positions), 'shape mismatch')
        raw = v.body[p]
        raw_diff = [k for k, (a, b) in enumerate(zip(raw, reference, strict=True)) if a != b]
        check(all(any(0 <= k-off < 4 for off in positions) for k in raw_diff), 'non-reference change')
        evidence[hex(p)] = dict(raw_difference_offsets=raw_diff, sha256=digest(raw))
    return dict(entries=evidence, size=len(reference), normalized_sha256=normalized,
                four_byte_offsets=positions)


def codec(v):
    readers = [
        (0x2f48650, 0x64e2740, 0x33ef4f0, 0x41fb860, 0x31d5e50, 0x2f7fe90),
        (0x17d4770, 0x64e2660, 0x33ee380, 0x2d114a0, 0x19ccaf0, 0x17fbb40),
        (0x2f59a60, 0x64e2638, 0x34513c0, 0x41fb6d0, 0x31d5e50, 0x2f7fe90),
    ]
    for p, got, scalar, array, ignore, invalid_len in readers:
        v.check(p, p+16, 'cmp rcx, 0xa')
        v.edge(p, p+20, p+51, 'jne')
        v.edge(p, p+104, p+193, 'js')
        v.edge(p, p+108, p+321, 'jmp')
        v.edge(p, p+199, p+321, 'ja')
        v.edge(p, p+204, p+235, 'jae')
        instructions(v, p, [(106, 'xor edi, edi'), (193, 'mov dil, 0xe0'),
                            (196, 'cmp cl, 0xdf'), (201, 'cmp cl, 0x90'),
                            (307, 'movsxd r8, dword ptr [rax + rdi*4]'),
                            (311, 'add r8, rax'), (314, 'jmp r8')])
        check(all(slot(v, p, 300, k) == p+317 for k in range(0xcc, 0xd4)), 'integer markers')
        v.edge(p, p+331, got)
        check(v.ptr(got) == scalar, 'scalar selector')
        v.edge(p, p+245, p+517, 'jmp')
        v.edge(p, p+568, array)
        v.edge(scalar, scalar+650, 0x41fb020)
        # Negative fixint and all signed integer tags reach the same
        # custom error. Unsigned 64-bit has a separate path.
        check({hex(tag): slot(v, scalar, 21, tag-0xc0)-scalar
               for tag in (0xe0, 0xd0, 0xd1, 0xd2, 0xd3, 0xcf)} ==
              {'0xe0': 260, '0xd0': 453, '0xd1': 282, '0xd2': 127, '0xd3': 486, '0xcf': 509},
              'signed and unsigned table')
        for off in (181, 277, 341):
            v.edge(scalar, scalar+off, scalar+637, 'jmp')
        v.edge(scalar, scalar+591, scalar+637, 'js')
        v.edge(array, array+154, invalid_len)
        check(v.literal(rip(v.at(invalid_len, invalid_len+67)), 16) == b'\x0finvalid length ',
              'empty array error')
        v.edge(array, array+247, 0x64e2580)
        v.edge(array, array+292, ignore)
        formatter = v.ptr(rip(v.at(array, array+135))+24)
        check(v.literal(rip(v.at(formatter, formatter+34)), 19) == b'\x03u64\xc0\x0c for NtlPriv\0',
              'array expectation template')
    bare = 0x33ef4f0
    instructions(v, bare, [(9, 'lea eax, [r8 - 0xc0]'), (16, 'cmp eax, 0x20'),
                           (28, 'movsxd rax, dword ptr [r8 + rax*4]'), (32, 'add rax, r8'), (35, 'jmp rax'),
                           (260, 'movsx rax, cl'), (269, 'test al, al'), (469, 'movsx rax, byte ptr [rdx]'),
                           (588, 'test rax, rax'), (610, 'bswap rdx'),
                           (621, 'mov qword ptr [rdi + 8], rdx'), (625, 'mov byte ptr [rdi], 9')])
    v.edge(bare, bare+271, bare+593, 'jns')
    v.edge(bare, bare+484, bare+583, 'jmp')
    v.edge(bare, bare+521, bare+599, 'jae')
    fmt = b'\x0einvalid value \xc0\x1e for NtlPriv when visiting i64\0'
    check(v.literal(rip(v.at(0x41fb020, 0x41fb020+26)), len(fmt)) == fmt, 'negative error template')
    v.edge(0x41fb020, 0x41fb020+56, 0x3046410)
    a = 0x41fb860
    instructions(v, a, [(17, 'mov r12d, dword ptr [rsi + 8]'), (21, 'test r12d, r12d'),
                         (29, 'lea ebp, [r12 - 1]'), (34, 'mov dword ptr [rsi + 8], ebp'),
                         (152, 'xor esi, esi'), (263, 'cmp al, 9'), (267, 'test ebp, ebp'),
                         (271, 'add r12d, -2'), (275, 'mov dword ptr [r14 + 8], r12d'),
                         (302, 'cmp al, 9'), (306, 'mov qword ptr [rbx + 8], r13')])
    v.edge(a, a+24, a+135, 'je')
    v.edge(a, a+269, a+306, 'je')
    v.edge(a, a+304, a+362, 'jne')
    outer = 0x2f48650
    instructions(v, outer, [(235, 'cmp cl, 0xa0'), (240, 'and cl, 0xf'),
                            (578, 'cmp al, 9'), (582, 'mov r14d, dword ptr [rsp + 0x78]'),
                            (587, 'test r14d, r14d'), (596, 'sub ebp, r14d'),
                            (605, 'mov byte ptr [rsp + 0x40], 4'),
                            (610, 'mov dword ptr [rsp + 0x44], ebp')])
    v.edge(outer, outer+580, outer+619, 'jne')
    v.edge(outer, outer+590, outer+1482, 'je')
    u = v.ptr(0x64e2580)
    check(u == 0x348e980, 'first array item is a plain u64')
    v.check(u, u+529, 'test rdx, rdx')
    v.edge(u, u+532, u+618, 'jns')
    v.edge(u, u+539, u+698, 'jmp')
    check(rip(v.at(u, u+769)) == 0x446a6b and
          v.literal(0x446a6b, 16) == b'\x0finvalid value: ', 'ordinary u64 invalid value')
    desc = rip(v.at(u, u+713))
    v.key(v.ptr(desc+24), v.ptr(desc+24)+11, 'u64')
    return [relatives(v, [row[j] for row in readers]) for j in (0, 2, 3)]


def writer(v):
    for root, offset in [(0x5480950, 0x4038), (0x5481900, 0x4ba8)]:
        v.check(root, root+2507, f'lea rdx, [r15 + {offset:#x}]')
        v.edge(root, root+2520, 0x5676f80)
    m = 0x5676f80
    v.key(m, m+17, 'reserve_accumulators')
    v.check(m, m+24, 'mov edx, 0x14')
    v.edge(m, m+35, 0x57cf860)
    v.edge(m, m+60, 0x4daa150, 'jmp')
    v.edge(0x4daa150, 0x4daa150+219, 0x52ca490)
    v.edge(0x52ca490, 0x52ca490+938, 0x58de5a0)
    p = 0x58de5a0
    instructions(v, p, [(14, 'mov r15, rsi'), (44, 'mov edx, 4'),
                        (184, 'cmp byte ptr [r14 + 0xb], 1'), (198, 'mov edx, 9'),
                        (221, 'mov rdx, qword ptr [r15 + 0x38]')])
    v.key(p, p+191, 'order_ntl')
    v.edge(p, p+189, p+221, 'jne')
    v.edge(p, p+206, 0x57cf860)
    v.edge(p, p+233, 0x57d00b0)
    w = 0x57d00b0
    instructions(v, w, [(14, 'cmp rdx, 0x100'), (23, 'test dl, dl'), (63, 'mov byte ptr [rax + rsi], dl'),
                        (89, 'cmp rdx, 0x10000'), (137, 'shr rax, 0x20')])
    for off, dest, op in [(21, 89, 'jae'), (25, 173, 'js'), (96, 131, 'jae'), (141, 209, 'jne')]:
        v.edge(w, w+off, w+dest, op)
    for off, child, mark, k, write, register in [
        (181, 0x57d0250, 0xcc, 42, 175, 'byte ptr [rcx + rax], sil'),
        (103, 0x57d0510, 0xcd, 42, 235, 'word ptr [rcx + rax], si'),
        (145, 0x57d0750, 0xce, 42, 231, 'dword ptr [rcx + rax], esi'),
        (212, 0x57d08e0, 0xcf, 43, 238, 'qword ptr [rcx + rax], rsi')]:
        v.edge(w, w+off, child)
        v.check(child, child+k, f'mov byte ptr [rcx + rax], {mark:#x}')
        v.check(child, child+write, 'mov '+register)
    for child, k, op in [(0x57d0510, 227, 'rol si, 8'), (0x57d0750, 225, 'bswap esi'),
                         (0x57d08e0, 231, 'bswap rsi')]:
        v.check(child, child+k, op)


def fixture_rows():
    rows = [line.split('\t') for line in
            (WORK / 'RE-012-i11358-state-file-trackers/records.tsv').read_text().splitlines()[1:]]
    selected = [r for r in rows if r[0] == '36' and r[1] == 'reserve_accumulators']
    check(len(rows) == 4134 and len(selected) == 1456 and sum(r[3] == 'ok' for r in selected) == 374,
          'slot 36 prior outcomes')
    prefix = '8105940a'
    # Hold the rest of the row constant. A wide or truncated marker may
    # consume subsequent bytes, so only assert the explicit cases below.
    suffix = ('ca3fc000009507cb3fe0000000000000cb40ac200000000000b7' +
              b'2024-01-02T03:04:05.678'.hex() + '09')
    lookup = {}
    for _, _, raw, result, detail in selected:
        if raw.startswith(prefix) and raw.endswith(suffix):
            token = raw[len(prefix):-len(suffix)]
            check(lookup.setdefault(token, (result, detail)) == (result, detail), 'fixture duplicate')
    chosen = {}
    for marker, value in [('00', 0), ('d005', 5), ('9105', 5), ('920506', 5),
                          ('cfffffffffffffffff', 2**64-1)]:
        result, detail = lookup[marker]
        check(result == 'ok' and detail.startswith(f'map:1:5=10/{value}/'), 'accepted operand '+marker)
        chosen[marker] = value
    for marker, error in [('ff', 'ntl_i64:-1'), ('d080', 'ntl_i64:-128'),
                          ('91ff', 'invalid_value:signed:-1'), ('90', 'invalid_length:0'),
                          ('9205c1', 'marker:c1'), ('930501c0', 'length_mismatch:2'),
                          ('9190', 'marker:90'), ('c40101', 'invalid_type:bytes'),
                          ('c0', 'invalid_type:unit')]:
        check(lookup[marker] == ('err', error), 'rejected operand '+marker)
        chosen[marker] = error
    # Same payload, independent enclosing types. For overlap retain the
    # exact error code or decoded amount, never just the acceptance bit.
    def outcome(result, detail):
        return int(detail.split('/')[1]) if result == 'ok' else detail

    pvs = {}
    for line in (WORK / 'RE-012-i11358-state-file-small-records/records.tsv').read_text().splitlines()[1:]:
        _, key, data, status, detail = line.split('\t')
        if key != 'pvs' or not (data.startswith('92') and data.endswith('cd1234')):
            continue
        marker = data[2:-6]
        if marker in lookup:
            value = int(detail.split(':')[1]) if status == 'ok' else detail
            check(value == outcome(*lookup[marker]), 'pvs conflict '+marker)
            pvs[marker] = value
    basis = {}
    for line in (WORK / 'RE-010-node115-vault-withdrawal/follower-balances/values.tsv').read_text().splitlines()[1:]:
        case, wire, result = line.split('\t')
        if not case.startswith('b:') or case[2:] not in lookup:
            continue
        marker = case[2:]
        if result.startswith('ok:'):
            value = int(result.split(':')[2])
        elif result.startswith('invalid value ') and result.endswith(' for NtlPriv when visiting i64'):
            value = 'ntl_i64:'+result.split(' ')[2]
        elif result == 'invalid length 0, expected u64 for NtlPriv':
            value = 'invalid_length:0'
        else:
            value = result
        check(value == outcome(*lookup[marker]), 'vault basis conflict '+marker)
        basis.setdefault(marker, []).append(dict(wire_sha256=digest(bytes.fromhex(wire)), detail=result))
    check(len(pvs) == 35 and len(basis) == 14 and all(len(rows) == 2 for rows in basis.values()),
          'peer comparisons')
    envelope = (WORK / 'RE-009-node115-abci-named-checkpoint/alternate.rmp').read_bytes()
    replay = (WORK / 'RE-009-node115-abci-typed-checkpoint/replay.tsv').read_text().splitlines()[1:]
    encoded = {}
    for line in replay:
        r = line.split('\t')
        if r[1:4] != ['exchange', '36', 'reserve_accumulators']:
            continue
        check(r[4:10] == ['0x2fd7d86', '0x5481328', '0x54822d8', '0x5676f80', '0x4038', '0x4ba8'],
              'named checkpoint call chain')
        slot_value = bytes.fromhex(r[11])
        encoded[r[0]] = digest(slot_value)
        if r[0] == 'alternate':
            check(slot_value.startswith(b'\x91\x92\0\x84\xa4spot\0\xa9order_ntl\0\xa6max_px')
                  and envelope.count(slot_value) == 1, 'synthetic frame field 36')
    check(set(encoded) == {'alternate', 'populated'}, 'writer coverage')
    return dict(slot36=dict(rows=len(selected), accepted=374, selected_operands=chosen),
                named_writer_sha256=encoded, pvs_overlap=pvs, vault_overlap=basis)


def controls(v, root):
    rejected = []
    for what, check_bad in [
        ('USDC spelling at reserve map arm', lambda: v.key(0x3127230, 0x3127230+995, 'UsdcNtl')),
        ('seven-byte sequence label', lambda: v.check(0x3127230, 0x3127230+5007, 'mov ecx, 7')),
        ('USDC decoder at order_ntl', lambda: v.edge(0x3127230, 0x3127230+1002, 0x2f59a60)),
        ('bare reader for tuple item', lambda: v.edge(0x41fb860, 0x41fb860+247, 0x64e2740)),
        ('wrong sign branch', lambda: v.edge(0x33ef4f0, 0x33ef4f0+591, 0x33ef4f0+637, 'jns')),
        ('spot word as order_ntl', lambda: v.check(0x58de5a0, 0x58de5a0+221, 'mov rdx, qword ptr [r15 + 0x30]')),
        ('signed writer', lambda: v.edge(0x58de5a0, 0x58de5a0+233, 0x4e386d0)),
        ('wrong uint64 tag', lambda: v.check(0x57d08e0, 0x57d08e0+43, 'mov byte ptr [rcx + rax], 0xd3')),
        ('modified tracker source', lambda: previous(TRACKERS, (root / TRACKERS).read_bytes()+b' ')),
    ]:
        try:
            check_bad()
        except ValueError:
            rejected.append(what)
        else:
            raise ValueError('unexpected acceptance '+what)
    return rejected


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument('--source-root', type=Path, default=Path.cwd())
    parser.add_argument('--save', action='store_true')
    args = parser.parse_args()
    inputs()
    print('node', SHA)
    verify(args.source_root)
    v = View()
    labels(v)
    shapes = codec(v)
    writer(v)
    fixture = fixture_rows()
    neg = controls(v, args.source_root)
    evidence = dict(target_sha256=SHA, source_base=BASE, previous=OLD, current=NEW, raw=v.evidence(),
                    peer_shapes=shapes, previous_observations=fixture, controls=neg)
    raw = (json.dumps(evidence, indent=2, sort_keys=True)+'\n').encode()
    result = HERE / 'observations.json'
    if args.save:
        with result.open('xb') as out:
            out.write(raw)
    check(result.read_bytes() == raw, 'static report drift')
    print('map, sequence and vault basis Ntl (3), pvs UsdcNtl (7)')
    print('decoded', len(v.fns), 'FDEs,', len(v.calls), 'edges,', len(v.slots), 'relocations')
    for item in shapes:
        diffs = [len(e['raw_difference_offsets']) for e in item['entries'].values()]
        print('peer comparison', item['size'], 'bytes, four-byte references', len(item['four_byte_offsets']),
              'raw differences vs reserve', diffs)
    print('slot 36', fixture['slot36']['rows'], 'historical rows,',
          fixture['slot36']['accepted'], 'accepted,',
          len(fixture['slot36']['selected_operands']), 'directed examples')
    print('cross-checked', len(fixture['pvs_overlap']), 'pvs operands and',
          len(fixture['vault_overlap']), 'vault basis operands in each of two forms')
    print('two write paths, five integer widths,', len(neg), 'negatives')
    print('observations.json', digest(raw))


if __name__ == '__main__':
    main()
