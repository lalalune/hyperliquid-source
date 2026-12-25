# SPDX-License-Identifier: MIT
"""RE-007 #3916. Predict six MarginTierSerde placements from disjoint table writers."""
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, 'tools')
from elf_index import sections
from fde_extents import eh_frame_records

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
KEYS = ('lower_bound', 'max_leverage', 'maintenance_deduction')
RESERVE = 'do_reserve_and_handle'
ROLES = ('write_map_len', 'write_array_len', 'write_str', 'write_uint', RESERVE)
# Table FallibleWriter, table Vec, tier FallibleWriter, tier Vec
GROUPS = [(0x274e5a0, 0x274e900, 0x274f5c0, 0x274f300),
          (0x38b5d80, 0x38b60e0, 0x38b6bc0, 0x38b66d0),
          (0x4d713c0, 0x4d71b30, 0x4d72350, 0x4d724b0)]
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def digest(data):
    return hashlib.sha256(data).hexdigest()


def only(items):
    item, = items
    return item


def build():
    target = Path('work/r60/clean').resolve()
    env = dict(os.environ, CARGO_TARGET_DIR=str(target),
               RUSTFLAGS='-Csymbol-mangling-version=v0 -Csave-temps')
    cmd = ['cargo', '+1.95.0', 'rustc', '-j2', '--offline', '--locked', '--release',
           '--manifest-path', 'src/node115-risk-margin-table-serde/Cargo.toml',
           '--bin', 'risk_margin_table_serde', '--', '-Clinker=true']
    print(env['RUSTFLAGS'], *cmd)
    subprocess.run(cmd, env=env, check=True)
    found = {}
    for file in sorted((target / 'release/deps').glob('risk_margin_table_serde-*.o')):
        with file.open('rb') as stream:
            elf = ELFFile(stream)
            table = elf.get_section_by_name('.symtab')
            for sym in table.iter_symbols():
                name = sym.name
                if not ('15MarginTierSerde' in name and '9Serialize9serialize' in name
                        and '9rmp_serde6encode10Serializer' in name and sym['st_size']):
                    continue
                section = elf.get_section(sym['st_shndx'])
                code = section.data()
                assert sym['st_info']['type'] == 'STT_FUNC' and sym['st_value'] == 0
                assert len(code) == sym['st_size']
                mode = 'fallible' if 'FallibleWriter' in name else 'vec'
                assert mode not in found
                print(mode, name, code.hex())
                fields = []
                for rel in elf.get_section_by_name('.rela' + section.name).iter_relocations():
                    off, kind = rel['r_offset'], rel['r_info_type']
                    ref = table.get_symbol(rel['r_info_sym'])
                    assert rel['r_addend'] == -4 and code[off:off+4] == bytes(4)
                    if kind == 4:
                        role = only(r for r in ROLES if r in ref.name)
                        if role != RESERVE:
                            assert ('FallibleWriter' in ref.name) == (mode == 'fallible')
                    else:
                        assert kind == 2
                        pos = ref['st_value']
                        data = elf.get_section(ref['st_shndx']).data()
                        role = data[pos:pos+ref['st_size']].decode()
                        assert role in KEYS
                    fields.append((off, kind, role))
                    print(f'RELA +{off:x} type={kind} A=-4 {role}', ref.name)
                assert len(fields) == 11
                found[mode] = code, fields
    return found


def decode(code, va):
    ins = list(MD.disasm(code, va))
    assert sum(i.size for i in ins) == len(code)
    starts = {i.address for i in ins}
    for i in ins:
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            assert i.operands[0].imm in starts
    return ins


def helper_symbols():
    result = {}
    for packet in ('rmp-encode', 'sort-reverse'):
        path = HERE.parent / f'RE-002-node115-{packet}-link/linked-comparison.json'
        report = json.loads(path.read_text())
        assert report['target_sha256'] == SHA
        for r in report['records']:
            name = r.get('symbol') or r['source_symbol']
            for role in ROLES:
                if role in name:
                    result[r['sha256']] = role
    return result


def predict(peer, mode, body, symbols, rodata):
    ins = decode(body(peer), peer)
    calls = [(i.address, i.operands[0].imm) for i in ins
             if i.mnemonic == 'call' and i.operands[0].type == cs.CS_OP_IMM]
    bindings = {}
    needed = ROLES[:4] if mode == 'fallible' else ROLES[3:]
    for site, dst in calls:
        if dst not in extents:
            continue
        role = symbols.get(digest(body(dst)))
        if role in needed:
            assert bindings.setdefault(role, dst) == dst
    # The middle uint helper is absent from the placed-helper corpus.
    # Point has two numeric fields, independently of either margin type.
    if mode == 'fallible' and 'write_uint' not in bindings:
        point = decode(body(0x38bce40), 0x38bce40)
        seq = [i.operands[0].imm for i in point if i.mnemonic == 'call']
        m, a, s = (bindings[k] for k in ROLES[:3])
        assert seq == [m, a, s, seq[3], s, seq[3]]
        assert len(body(seq[3])) == 626 and seq[3] in dict(calls).values()
        helper = decode(body(seq[3]), seq[3])
        for op in ('rdx, 0x100', 'rdx, 0x10000'):
            check = only(i for i in helper if i.mnemonic == 'cmp' and i.op_str == op)
            print(f'uint {check.address:x} cmp {op}')
        for marker in range(0xcc, 0xd0):
            store = next(i for i in helper if i.mnemonic == 'mov' and
                         i.op_str.startswith('byte ptr') and i.op_str.endswith(f', {marker:#x}'))
            print(f'uint {store.address:x} mov {store.op_str}')
        bindings['write_uint'] = seq[3]
        print('Point 0x38bce40 direct calls', *map(hex, seq))
    assert set(bindings) == set(needed)
    for role, dst in bindings.items():
        site = next(pc for pc, dest in calls if dest == dst)
        print(f'peer {peer:x} {site:x} call {dst:x} {role}', len(body(dst)), digest(body(dst)))
    if mode == 'fallible':
        anchors = [(i.address, i.address+i.size+i.disp) for i in ins if 'rip' in i.op_str]
        site, addr = only((pc, v) for pc, v in anchors if rodata(v, 12) == b'margin_tiers')
        pos = addr + 12
        if rodata(pos, 15) == b'MarginTierSerde':
            pos += 15
        print(f'peer {site:x} margin_tiers={addr:x} keys={pos:x}')
        for key in KEYS:
            assert rodata(pos, len(key)) == key.encode()
            bindings[key] = pos
            pos += len(key)
    return bindings


def compare(va, target, obj, bindings, verbose=False):
    code, fields = obj
    assert len(code) == len(target)
    ins = decode(code, va)
    cursor = 0
    for off, kind, role in fields:
        assert cursor <= off and code[cursor:off] == target[cursor:off]
        i = only(i for i in ins if i.address + i.size == va + off + 4)
        if kind == 4:
            assert i.mnemonic == 'call' and i.bytes[0] == 0xe8 and i.imm_size == 4
        else:
            assert 'rip' in i.op_str and i.disp_size == 4
        expected = bindings[role] - 4 - (va + off)
        assert struct.unpack_from('<i', target, off)[0] == expected
        cursor = off + 4
        if verbose:
            print(f'{i.address:x} {i.mnemonic} {role} -> {bindings[role]:x} disp={expected}')
    assert code[cursor:] == target[cursor:]


rejected = 0


def reject(*args):
    global rejected
    try:
        compare(*args)
    except AssertionError:
        rejected += 1
        return
    raise ValueError('corruption accepted')


if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError('assertions required')
    data = Path('artifacts/node/115/hl-node').read_bytes()
    assert digest(data) == SHA
    print(SHA, cs.__version__, elftools.__version__)
    version = subprocess.check_output(['rustc', '+1.95.0', '-vV'], text=True)
    assert 'host: x86_64-unknown-linux-gnu' in version
    print(version.strip())
    secs = {s['name']: s for s in sections(data)}
    extents = {r['start']: r['end'] for r in eh_frame_records(data)[1]}

    def read(section, addr, size):
        s = secs[section]
        delta = addr - s['address']
        if not 0 <= delta <= s['size'] - size:
            return b''
        pos = s['offset'] + delta
        return data[pos:pos+size]

    def body(va):
        part = read('.text', va, extents[va]-va)
        assert part
        return part

    def rodata(addr, size):
        return read('.rodata', addr, size)

    report = HERE.parent / 'RE-007-i3916-risk-margin-table-serde-wave2/records.json'
    rows = {r['start']: r for r in json.loads(report.read_text())['records']}
    objects = build()
    symbols = helper_symbols()
    plans = []
    for fw, vec, f, v in GROUPS:
        fb = predict(fw, 'fallible', body, symbols, rodata)
        vb = predict(vec, 'vec', body, symbols, rodata)
        vb[KEYS[-1]] = fb[KEYS[-1]]
        plans.extend([(f, 'fallible', fb), (v, 'vec', vb)])
    raw = total = 0
    assert len(plans) == 6
    for index, (va, mode, bindings) in enumerate(plans):
        obj = objects[mode]
        code, fields = obj
        target = body(va)
        assert digest(code) == rows[va]['source_body_sha256']
        assert digest(target) == rows[va]['target_body_sha256']
        equal = sum(a == b for a, b in zip(target, code))
        raw += equal
        total += len(code)
        print(f'FDE {va:x}..{extents[va]:x} raw={equal}/{len(code)}', target.hex())
        compare(va, target, obj, bindings, True)
        for off in [0] + [field[0] for field in fields]:
            bad = bytearray(target)
            bad[off] ^= 1
            reject(va, bad, obj, bindings)
        reject(va, target[:-1], obj, bindings)
        other = plans[(index+2) % len(plans)][2]
        key = KEYS[-1]
        reject(va, target, obj, dict(bindings, maintenance_deduction=other[key]))
        reject(va, target, obj, dict(bindings, write_uint=other['write_uint']))
        if mode == 'fallible':
            reject(va, target, obj, dict(bindings, write_map_len=bindings['write_array_len'],
                                         write_array_len=bindings['write_map_len']))
        print('rejected opcode, 11 displacements, truncation, duplicate literal, foreign uint',
              'and map/array swap' if mode == 'fallible' else 'OK')
    print(f'raw={raw}/{total} placed={total}/{total} fields=66 controls={rejected}')
