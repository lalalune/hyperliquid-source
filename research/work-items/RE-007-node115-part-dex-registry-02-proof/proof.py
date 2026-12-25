"""Static #115 Hip3State link. Run from the checkout root with python3 -B."""
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone as cs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
B4 = HERE.parent / 'RE-007-node115-dex-registry-identity-batch-4'
sys.path.insert(0, str(B4))
import verify as b4

START = 0x2bc06a0
SIZE = 601
SOURCE = '49a6f27d5fe8f0e96c644a22959547a415f519c57c6d75f9c01c2d4dd2312273'
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def records(path):
    data = json.loads(path.read_text())
    assert data['target_sha256'] == b4.SHA
    return data['records']


def decode(t, start):
    body = t.read(start, t.fde[start] - start)
    ins = list(md.disasm(body, start))
    assert sum(i.size for i in ins) == len(body)
    return ins


def witnesses(t):
    # Only disjoint FDEs supply the symbols. Decode the peer references again.
    rows = {r['start']: r for r in records(B4 / 'records.json')
            if r['start'] in (0x2bc0900, 0x2bc0db0, 0x2bc47f0)}
    data, calls = {}, {}
    for base, row in rows.items():
        assert t.fde[base] == row['end']
        assert b4.digest(t.read(base, row['end'] - base)) == row['target_body_sha256']
        sites = {i.address + i.size - 4: i for i in decode(t, base)}
        for x in row['relocations']:
            if x['role'] == 'constant' and base == 0x2bc0900:
                i = sites[base + x['offset']]
                assert i.mnemonic in ('lea', 'movups') and i.operands[1].mem.base == cs.x86.X86_REG_RIP
                va = i.address + i.size + i.disp
                value = x['value'].encode()
                assert t.read(va, len(value)) == value
                assert data.setdefault(value, va) == va
            if x['role'] == 'function' and base != 0x2bc0900:
                name = x['symbol']
                if not name.endswith(('write_map_lenE', 'write_array_lenE', 'write_strE',
                                      'write_uintE', '7newtypeE')):
                    continue
                i = sites[base + x['offset']]
                assert i.mnemonic == 'call' and i.size == 5
                va = i.operands[0].imm
                assert va in t.fde and calls.setdefault(name, va) == va
                print('peer', hex(i.address), 'call', hex(va), name)
    # deploy_time is split across immediates in the sibling. Verify the packed run.
    key = b'deploy_time'
    data[key] = data[b'last_settlement_time'] + len(b'last_settlement_time')
    assert data[key] + len(key) == data[b'n_reserve_deployments_used']
    assert t.read(data[key], len(key)) == key
    assert len(calls) == 5
    newtype = next(va for name, va in calls.items() if name.endswith('7newtypeE'))
    batch5 = HERE.parent / 'RE-007-node115-dex-registry-identity-batch-5'
    helper, = [r for r in records(batch5/'records.json') if r['start'] == newtype]
    assert 'serialize_newtype_struct' in helper['symbol']
    assert t.fde[newtype] == helper['end']
    assert b4.digest(t.read(newtype, helper['bytes'])) == helper['target_body_sha256']
    print('newtype target', hex(newtype), helper['raw_equal_bytes'], 'of', helper['bytes'])
    verified = {newtype}
    for group in ('encode', 'shared'):
        path = HERE.parent / f'RE-002-node115-rmp-{group}-link/linked-comparison.json'
        for r in records(path):
            name = b4.stable(r['symbol'])
            va = int(r['id'].split('-')[-1], 16)
            if group == 'shared' and name.endswith('14serialize_boolE') and r['id'].startswith('node115-w20-rmp-serde-a-') and va < 0x3000000:
                assert name not in calls
                calls[name] = va
            if calls.get(name) == va:
                assert t.fde[va] == va + r['length']
                assert b4.digest(t.read(va, r['length'])) == r['sha256']
                verified.add(va)
                print('linked helper', r['id'], r['length'], name)
    assert len(calls) == 6 and verified == set(calls.values())
    return data, calls


def table_address(t, obj, sx, tab):
    entries = obj.rel[tab]
    assert [x[0] for x in entries] == [0, 4, 8, 12]
    offsets = []
    starts = {i.address for i in md.disasm(obj.data(sx), 0)}
    for off, kind, si, add in entries:
        assert kind == 2 and obj.sym[si][2] == sx
        offsets.append(obj.sym[si][3] + add - off)
        assert offsets[-1] in starts
        print('table PC32', off, 'body', add)
    sec = next(s for s in t.secs if s['name'] == '.rodata')
    start = sec['address']
    pool = t.read(start, sec['size'])
    hits = [start + 4*j for j, (n,) in enumerate(struct.iter_unpack('<i', pool))
            if start + 4*j + n == START + offsets[0]]
    hits = [a for a in hits if all(a + n == START + d for n, d in
                                   zip(struct.unpack('<4i', t.read(a, 16)), offsets))]
    va, = hits
    print('unique rodata switch', hex(va), 'arms', *map(hex, offsets))
    return va


def link(t, path, obj, sx, tmp, data, calls):
    with path.open('rb') as f:
        elf = ELFFile(f)
        names = [s.name for s in elf.iter_sections()]
    bindings = {}
    options = []
    assert len(obj.rel[sx]) == 24
    for off, kind, si, add in obj.rel[sx]:
        name, typ, section, pos, size = obj.sym[si]
        assert add == -4
        if kind == 4:
            label = b4.stable(name)
            va = calls[label]
        else:
            assert kind == 2
            if typ == 3:
                tab = section
                va = table_address(t, obj, sx, tab)
                table = va
                label = 'switch'
            else:
                value = obj.data(section)[pos:pos+size]
                va = data[value]
                label = repr(value)
        print(f'+{off:03x}', 'PLT32' if kind == 4 else 'PC32', add, hex(va), label)
        if name:
            bindings[name] = va
            if section:
                options.append('--globalize-symbol=' + name)
    # Keep original text and switch input sections. Bind references in GNU ld.
    script = [f'"{name}" = {va};' for name, va in bindings.items()]
    script += ['SECTIONS {', f'.body {START} : {{ *("{names[sx]}") }}',
               f'.arms {table} : {{ *("{names[tab]}") }}', '/DISCARD/ : { *(*) }', '}']
    (tmp/'layout').write_text('\n'.join(script))
    subprocess.run(['objcopy', *sorted(set(options)), path, tmp/'input.o'], check=True)
    subprocess.run(['ld', '-r', '-T', 'layout', 'input.o', '-o', 'partial.o'], cwd=tmp, check=True)
    subprocess.run(['objcopy', '--strip-unneeded', 'partial.o', 'clean.o'], cwd=tmp, check=True)
    subprocess.run(['ld', '-e', hex(START), '--section-start=.body=' + hex(START),
                    '--section-start=.arms=' + hex(table), 'clean.o', '-o', 'linked'], cwd=tmp, check=True)
    with (tmp/'linked').open('rb') as f:
        elf = ELFFile(f)
        arms = elf.get_section_by_name('.arms').data()
        assert arms == t.read(table, 16)
        print('linked switch', arms.hex())
        return elf.get_section_by_name('.body').data()


def run(directory, tmp):
    t = b4.Target()
    print('node115', b4.SHA)
    assert t.fde[START] == START + SIZE
    caller = decode(t, 0x2bc1e40)
    for i in caller:
        if 0x2bc2170 <= i.address <= 0x2bc217f:
            print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)
    assert any(i.address == 0x2bc217f and i.mnemonic == 'call' and
               i.operands[0].imm == START for i in caller)
    data, calls = witnesses(t)
    candidates = {}
    for path in sorted(directory.glob('dex_codec115.dex_codec115.*.rcgu.o')):
        obj = b4.Obj(path.read_bytes())
        for name, kind, sx, pos, size in obj.sym:
            if kind == 2 and size == SIZE and 'Hip3State' in name:
                assert pos == 0
                candidates.setdefault(b4.digest(obj.data(sx)), (path, obj, sx))
    assert len(candidates) == 2
    path, obj, sx = candidates.pop(SOURCE)
    raw = obj.data(sx)
    print('object', raw.hex())
    linked = link(t, path, obj, sx, tmp, data, calls)
    print('linked', linked.hex())
    target = t.read(START, SIZE)
    def compare(candidate):
        if len(candidate) != SIZE or candidate != linked:
            raise ValueError('FDE mismatch')

    compare(target)
    ins = decode(t, START)
    starts = {i.address for i in ins}
    for i in ins:
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            assert i.operands[0].imm in starts
        if i.mnemonic in ('call', 'jmp', 'ret'):
            print(f'{i.address:#x} {i.mnemonic} {i.op_str}'.rstrip())
    diff = {i for i in range(SIZE) if target[i] != raw[i]}
    assert diff == {off+j for off, *_ in obj.rel[sx] for j in range(4)}
    _, other, idx = next(iter(candidates.values()))
    mismatches = sum(a != b for i, (a, b) in enumerate(zip(other.data(idx), target)) if i not in diff)
    assert mismatches
    print('alternate pattern mismatches outside fields', mismatches)
    for off in [0] + [x[0] for x in obj.rel[sx]]:
        corrupt = bytearray(target)
        corrupt[off] ^= 1
        try:
            compare(corrupt)
        except ValueError:
            continue
        raise AssertionError(f'accepted corrupt byte {off}')
    try:
        compare(target[:-1])
    except ValueError:
        pass
    else:
        raise AssertionError('accepted truncated input')
    print('rejected opcode, 24 corrupt displacements, truncated FDE')
    print('0x2bc06a0 raw', SIZE-len(diff), 'linked', SIZE, 'of', SIZE, b4.digest(linked))


if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError('assertions required')
    os.environ['CARGO_BUILD_JOBS'] = '2'
    with tempfile.TemporaryDirectory(dir=Path('work').resolve()) as d:
        tmp = Path(d)
        cmd = b4.rustc_command(str(tmp/'cargo'))
        b4.build(cmd, tmp/'obj', b4.NT, 3)
        run(tmp/'obj', tmp)
