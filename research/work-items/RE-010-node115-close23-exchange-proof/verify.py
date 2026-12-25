"""Static Linux node #115 exchange reserve comparison, from repository root."""
from contextlib import redirect_stdout
import csv
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys

import capstone as cs
import elftools
from elftools.dwarf.callframe import CallFrameInfo, FDE
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).parent
BASE = HERE.parent
PRIOR = BASE / 'RE-010-i3919-exchange-rodata-got-placements'
WORK = Path('work/c23build')
RELEASE = WORK / 'release'
TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
UTIL, RATE, DIV = 0x36a09f0, 0x36a0d80, 0x63efec0
INFO, REPORT, VOTE = 0x2f0f3b0, 0x38e64b0, 0x4215700
SCALE = struct.pack('<d', 1e14)
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def check(ok, msg):
    if not ok:
        raise ValueError(msg)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def run(*args):
    return subprocess.check_output(args)


def build():
    rust = ['rustc', '+1.95.0']
    print(run(*rust, '-V').decode().strip(), sys.version.split()[0], cs.__version__, elftools.__version__)
    run('cargo', '+1.95.0', 'build', '--offline', '--locked', '--release', '-j2',
        '--manifest-path', 'src/exchange/Cargo.toml', '--target-dir', WORK)
    common = rust + ['--edition=2021', '--crate-type=rlib', '-O']
    abi = WORK / 'libabi.rlib'
    run(*common, '--crate-name', 'abi', '-Coverflow-checks=yes', '-Ccodegen-units=1',
        BASE / 'RE-007-node115-stream-e2-logic-byte-matches/lib.rs', '-o', abi)
    lib = RELEASE / 'libexchange.rlib'
    obj = WORK / 'reader.o'
    run(*common, '--emit=obj', '--extern', f'abi={abi}', '--extern', f'exchange={lib}',
        '-L', f'dependency={RELEASE}/deps', HERE / 'reader.rs', '-o', obj)
    objects = [ELFFile(io.BytesIO(run('ar', 'p', lib, member)))
               for member in run('ar', 't', lib).decode().splitlines() if member.endswith('.o')]
    projected = function(objects, '11BoleReserve15utilization_f64')
    print('projected utilization size', len(projected[0]), 'excluded')
    return {UTIL: function([ELFFile(io.BytesIO(obj.read_bytes()))], '18record_utilization'),
            RATE: function(objects, '13ReserveRecord22yearly_borrow_rate_f64')}


def function(objects, marker):
    (elf, sym), = [(e, s) for e in objects for s in e.get_section_by_name('.symtab').iter_symbols()
                   if marker in s.name and s['st_info']['type'] == 'STT_FUNC' and s['st_size']]
    sec = elf.get_section(sym['st_shndx'])
    check(sym['st_value'] == 0 and sym['st_size'] == sec.data_size, 'unexpected function section')
    rel = elf.get_section_by_name('.rela' + sec.name)
    syms = elf.get_section(rel['sh_link'])
    fields = []
    for r in rel.iter_relocations():
        s = syms.get_symbol(r['r_info_sym'])
        off, kind = r['r_offset'], r['r_info_type']
        check(r['r_addend'] == -4 and sec.data()[off:off+4] == bytes(4), 'unexpected RELA')
        literal = None
        if kind == 2:
            pool = elf.get_section(s['st_shndx'])
            size = {'.rodata.cst8': 8, '.rodata.cst16': 16}[pool.name]
            literal = pool.data()[s['st_value']:s['st_value']+size]
        else:
            check(kind == 9 and s.name == '__udivti3', 'unexpected helper')
        fields.append((off, kind, s.name, literal))
    return sec.data(), fields


def bodies(elf):
    sec = elf.get_section_by_name('.eh_frame')
    frames = CallFrameInfo(io.BytesIO(sec.data()), sec.data_size, sec['sh_addr'],
                           elf.get_dwarf_info().structs, for_eh_frame=True)
    text = elf.get_section_by_name('.text')
    code = text.data()
    out = {}
    with open('work/index/node-115-fde.tsv') as f:
        for row in csv.DictReader(f, delimiter='\t'):
            va = int(row['start_va'], 16)
            if va not in (UTIL, RATE, DIV, INFO, REPORT, VOTE):
                continue
            entry = frames._parse_entry_at(int(row['fde_va'], 16) - sec['sh_addr'])
            n = int(row['size'])
            check(isinstance(entry, FDE) and entry['initial_location'] == va
                  and entry['address_range'] == n, 'FDE')
            pos = va - text['sh_addr']
            out[va] = code[pos:pos+n]
            print('FDE', hex(va), n, sha(out[va]))
    return out


def cfg(va, data, full=False):
    todo, code = [va], {}
    while todo:
        pc = todo.pop()
        if pc in code:
            continue
        check(va <= pc < va + len(data), f'branch outside FDE {pc:x}')
        ins = next(MD.disasm(data[pc-va:pc-va+15], pc))
        code[pc] = ins
        if ins.group(cs.CS_GRP_JUMP):
            check(ins.operands[0].type == cs.CS_OP_IMM, 'indirect branch')
            todo.append(ins.operands[0].imm)
        if not full and ins.mnemonic == 'call' and pc + ins.size == va + len(data):
            continue
        if ins.mnemonic not in ('jmp', 'ret', 'ud2', 'int3'):
            todo.append(pc + ins.size)
    if full:
        end = va
        for pc in sorted(code):
            check(pc == end, 'CFG gap or overlap')
            end += code[pc].size
        check(end == va + len(data), 'CFG tail')
    return code


def ref(ins):
    mem = ins.operands[-1].mem
    check(mem.base == cs.x86.X86_REG_RIP, 'expected RIP')
    return ins.address + ins.size + mem.disp


def binding(c, site, slot, sequence):
    call = c[site]
    check(call.mnemonic == 'call' and ref(call) == slot, 'caller slot')
    for pc, expected in sequence:
        check(c[pc].mnemonic + ' ' + c[pc].op_str == expected, 'consumer ABI')
    print('consumer', hex(site), call.bytes.hex(), hex(slot), *[c[p].bytes.hex() for p, _ in sequence])


def peer_scale(code, ro, base):
    sites = (0x2f0f7fd, 0x2f0f8b3, 0x4215736, 0x4215770, 0x42157cd)
    check(code[0x2f0f805].op_str == 'xmm0, xmm1' and code[0x2f0f805].mnemonic == 'divsd'
          and code[sites[0]].op_str.startswith('xmm1,'), 'peer load use')
    check(all(code[s].mnemonic == 'divsd' for s in sites[1:]), 'peer division')
    refs = {ref(code[s]) for s in sites}
    check(len(refs) == 1, 'peer disagreement')
    addr = refs.pop()
    check(ro[addr-base:addr-base+8] == SCALE, 'scale data')
    print('scale copies', ro.count(SCALE), 'consensus', hex(addr),
          *(f'{s:x}={code[s].bytes.hex()}' for s in sites))
    return addr


def reject(label, reason, fn):
    try:
        fn()
    except ValueError as exc:
        check(str(exc) == reason, 'unexpected control failure')
        print('rejected', label, reason)
        return
    raise ValueError('control accepted')


def compare(va, obj, target, scale, div, ro, base):
    raw, fields = obj
    code = cfg(va, target, True)
    check(len(raw) == len(target), 'extent')
    print(hex(va), 'instructions', len(code), 'object', raw.hex())
    print('object differences', [i for i, x in enumerate(raw) if x != target[i]])
    resolved = bytearray(raw)
    residual = None
    for off, kind, name, literal in fields:
        if literal == SCALE:
            dest = scale
            residual = off
        elif literal is None:
            dest = div
        else:
            check(ro.count(literal) == 1, 'ambiguous vector')
            dest = base + ro.index(literal)
        value = struct.pack('<i', dest - 4 - (va + off))
        resolved[off:off+4] = value
        print('RELA', off, kind, name if literal is None else 'constant', '-4', literal.hex() if literal else 'GOT',
              hex(dest), value.hex())
    check(resolved == target, 'raw identity')
    calls = [i for i in code.values() if i.mnemonic == 'call']
    check(len(calls) == (3 if va == UTIL else 7) and all(ref(i) == div for i in calls),
          'division calls')
    record, = [r for r in json.loads((PRIOR / 'linked-comparison.json').read_text())['records']
               if r['start'] == va]
    pos = record['source_offset']
    old = (PRIOR / 'linked-code.bin').read_bytes()[pos:pos+len(raw)]
    check(sha(old) == record['source_body_sha256'] and sha(raw) == record['original_body_sha256'],
          'prior object')
    differences = [i for i, x in enumerate(old) if x != target[i]]
    check(differences == list(range(residual, residual+4)), 'prior residual')
    print('prior differences', differences, 'placed', len(raw), 'equal', sha(resolved))


def main():
    binary = Path('artifacts/node/115/hl-node').read_bytes()
    check(sha(binary) == TARGET, 'digest')
    print('node115', TARGET)
    elf = ELFFile(io.BytesIO(binary))
    data = bodies(elf)
    check(sha(data[DIV]) == '989c6ef7689fca20c83d7a615696bb50b66e6d650095192c333970f100a4668e',
          'foundation division body')
    slots = {}
    got = elf.get_section_by_name('.got')
    for addr, info, dest in struct.iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data()):
        if info == 8 and dest in (DIV, RATE, UTIL) and got['sh_addr'] <= addr < got['sh_addr'] + got.data_size:
            check(dest not in slots, 'duplicate GOT entry')
            slots[dest] = addr
            print('RELATIVE', hex(addr), hex(dest))
    code = {}
    for v in (INFO, REPORT, VOTE):
        code.update(cfg(v, data[v]))
    binding(code, 0x38e686a, slots[UTIL], [
        (0x38e6862, 'lea rdi, [rsp + 0x10]'), (0x38e6867, 'mov rsi, r15'),
        (0x38e6870, 'cmp byte ptr [rsp + 0x10], 1'), (0x38e6875, 'je 0x38e694f'),
        (0x38e6884, 'mulsd xmm0, qword ptr [rsp + 0x18]')])
    binding(code, 0x2f0f6cc, slots[RATE], [
        (0x2f0f6c9, 'mov rdi, r13'), (0x2f0f6e3, 'movsd qword ptr [rsp + 0x38], xmm0'),
        (0x2f0f7f1, 'movsd xmm7, qword ptr [rsp + 0x38]')])
    section = elf.get_section_by_name('.rodata')
    ro, base = section.data(), section['sh_addr']
    scale = peer_scale(code, ro, base)
    bad = bytearray(ro)
    bad[scale-base] ^= 1
    reject('changed constant', 'scale data', lambda: peer_scale(code, bad, base))
    other = base + ro.index(SCALE, scale - base + 8)
    for va, obj in build().items():
        compare(va, obj, data[va], scale, slots[DIV], ro, base)
        check(ro[other-base:other-base+8] == SCALE, 'control copy')

        def wrong_pool():
            with redirect_stdout(io.StringIO()):
                compare(va, obj, data[va], other, slots[DIV], ro, base)

        reject('alternate copy ' + hex(other), 'raw identity', wrong_pool)
    print('PASS 907/907 no masks')


if __name__ == '__main__':
    main()
