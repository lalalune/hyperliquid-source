"""Offline RE-004 timed price comparison. Run at repository root."""
import hashlib
import io
import os
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone as cs
import elftools
from elftools.dwarf.callframe import CallFrameInfo
from elftools.elf.elffile import ELFFile

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BASE = 0x3be5790
ROOT = Path('src/node115-price-core')
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True
if not __debug__:
    raise RuntimeError('assertions required')


def digest(data):
    return hashlib.sha256(data).hexdigest()


def compile_object(out):
    env = dict(os.environ, RUST_TEST_THREADS='1', CARGO_BUILD_JOBS='2', CARGO_TARGET_DIR=str(out.resolve()))
    version = subprocess.check_output(['rustc', '+1.95.0', '-vV'], text=True)
    assert 'host: x86_64-unknown-linux-gnu' in version
    print(version.splitlines()[0], 'capstone', cs.__version__, 'pyelftools', elftools.__version__)
    for crate in [ROOT, ROOT/'timed']:
        env["CARGO_TARGET_DIR"] = str((out/"scalar" if crate == ROOT else out).resolve())
        for action in (['test', 'rustc'] if crate != ROOT else ['test']):
            cmd = ['cargo', '+1.95.0', action, '--offline', '--locked', '--release',
                   '--manifest-path', str(crate/'Cargo.toml')]
            if action == 'rustc':
                cmd += ['--', '--emit=obj', '-C', 'llvm-args=-jump-threading-threshold=0']
            print(' '.join(cmd))
            result = subprocess.run(cmd, env=env, text=True, capture_output=True)
            if result.returncode:
                raise RuntimeError(result.stderr[-2000:] + result.stdout[-1000:])
            for line in result.stdout.splitlines():
                if line.startswith('test ') and line.endswith(' ... ok'):
                    print(line)
    obj, = (out/'release/deps').glob('node115_timed_price-*.o')
    # Exercise the exact object used below as well as the ordinary release builds.
    archive = out/'release/libnode115_timed_price.rlib'
    member, = [m for m in subprocess.check_output(['ar', 't', archive], text=True).splitlines()
               if m.endswith('.o')]
    assert subprocess.check_output(['ar', 'p', archive, member]) == obj.read_bytes()
    deps = out/'release/deps'
    test = out/'boundaries'
    args = ['rustc', '+1.95.0', '--edition=2021', '--test', ROOT/'timed/tests/boundaries.rs',
            '-L', f'dependency={deps}', '--extern', f'node115_timed_price={archive}', '-o', test]
    for name in ('node115_base', 'node115_price_core'):
        lib, = deps.glob(f'lib{name}-*.rlib')
        args += ['--extern', f'{name}={lib}']
    subprocess.run(args, check=True)
    result = subprocess.check_output([test, '--test-threads=1'], text=True)
    assert '3 passed' in result
    print('compared object identical to rlib member, linked boundary replay 3 passed')
    return ELFFile(io.BytesIO(obj.read_bytes()))


def decode(data, base):
    ins = {i.address: i for i in MD.disasm(data, base)}
    assert sum(i.size for i in ins.values()) == len(data)
    return ins


def graph(ins):
    seen = set()
    todo = [min(ins)]
    while todo:
        addr = todo.pop()
        if addr in seen:
            continue
        seen.add(addr)
        op = ins[addr]
        if op.group(cs.CS_GRP_JUMP):
            assert op.operands[0].type == cs.x86.X86_OP_IMM
            assert op.operands[0].imm in ins, "jump leaves decoded body"
            todo.append(op.operands[0].imm)
        if op.mnemonic not in ('jmp', 'ret'):
            todo.append(addr + op.size)
    assert seen == set(ins)


def rip(i):
    mem = i.operands[-1].mem
    assert mem.base == cs.x86.X86_REG_RIP and i.disp_offset + 4 == i.size
    disp, = struct.unpack_from('<i', i.bytes, i.disp_offset)
    assert disp == mem.disp
    return i.address + i.size + disp


def verify():
    node = Path('artifacts/node/115/hl-node').read_bytes()
    assert digest(node) == SHA
    print('node #115', SHA)
    elf = ELFFile(io.BytesIO(node))
    eh = elf.get_section_by_name('.eh_frame')
    frames = CallFrameInfo(io.BytesIO(eh.data()), eh.data_size, eh['sh_addr'],
                           elf.get_dwarf_info().structs, True)

    def read(va, size):
        offset, = elf.address_offsets(va, size)
        return node[offset:offset+size]

    def body(record, va, length):
        h = frames._parse_entry_at(record-eh['sh_addr']).header
        assert (h.initial_location, h.address_range) == (va, length)
        data = read(va, length)
        print(f'FDE {record:#x} [{va:#x},{va+length:#x}) {length}', digest(data))
        return data

    target = body(0xe4e99c, BASE, 617)
    caller = decode(body(0xd85dfc, 0x2c32660, 768), 0x2c32660)
    helpers = {
        'last_bucket_start_time': (0x1046d1c, 0x14c2c50, 306),
        'signed_duration_since': (0xcbf1bc, 0x162a290, 411),
        'round': (0x103d450, 0x63efe40, 113),
    }
    for params in helpers.values():
        body(*params)
    dyn = {slot: dest for slot, info, dest in struct.iter_unpack(
        '<QQq', elf.get_section_by_name('.rela.dyn').data()) if info == 8}
    call = caller[0x2c3271b]
    assert call.mnemonic == 'call' and dyn[rip(call)] == BASE
    print(f'caller RELATIVE {rip(call):#x} -> {BASE:#x}')
    for a in (call.address, 0x2c32721, 0x2c32726, 0x2c3272b, 0x2c3272d):
        i = caller[a]
        print(hex(a), i.mnemonic, i.op_str)

    with tempfile.TemporaryDirectory(dir='work') as tmp:
        obj = compile_object(Path(tmp))
    section, = [s for s in obj.iter_sections() if s.name.startswith('.text.') and '5quote' in s.name]
    code = section.data()
    print(section.name, len(code), code.hex())
    print('target', target.hex())
    assert len(code) == 612
    ti, oi = decode(target, BASE), decode(code, 0)
    graph(ti)
    graph(oi)
    print('reachable instructions target/object', len(ti), len(oi))
    rel = obj.get_section_by_name('.rela'+section.name)
    symbols = obj.get_section(rel['sh_link'])
    mask = set()
    data_checks = []
    calls = []
    for r in rel.iter_relocations():
        off = r['r_offset']
        symbol = symbols.get_symbol(r['r_info_sym'])
        assert r['r_addend'] == -4
        i, = [i for i in oi.values() if i.disp_size and i.address+i.disp_offset == off]
        assert rip(i) == off+4
        j = ti[BASE+i.address+(4 if i.address >= 0x1c6 else 0)]
        dest = rip(j)
        assert j.mnemonic == i.mnemonic
        if r['r_info_type'] == 9:
            name, = [k for k in helpers if k in symbol.name]
            assert i.mnemonic == 'call' and dyn[dest] == helpers[name][1]
            calls.append(name)
            binding = f'GOTPCREL RELATIVE->{dyn[dest]:#x}'
        else:
            assert r['r_info_type'] == 2
            n = i.operands[-1].size
            value = symbol['st_value']
            literal = obj.get_section(symbol['st_shndx']).data()[value:value+n]
            assert len(literal) == n and literal == read(dest, n)
            data_checks.append((dest, literal))
            binding = 'PC32 '+literal.hex()
        print(f'+{off:03x} {symbol.name}-4 {binding} {j.address:#x} {j.mnemonic} -> {dest:#x}')
        mask.update(range(off, off+4))
    assert calls == list(helpers) and len(mask) == 88 and len(data_checks) == 19
    print('raw same-offset equal through shorter length', sum(a == b for a,b in zip(code,target)))

    def compare(buf):
        for lo, hi, shift in [(0, 0x1c0, 0), (0x1c6, 0x252, 4)]:
            assert all(buf[k] == target[k+shift] for k in range(lo,hi) if k not in mask), 'code'
        # Compare the two distinct branch arrangements, including return joins.
        local = decode(buf, 0)
        for table, origin, start, stop, expected in [
            (ti, BASE, 0x1c0, 0x1ca, ['jae 0x3be595a','mov rcx, rax','jmp 0x3be59ec']),
            (local, 0, 0x1c0, 0x1c6, ['jb 0x257']),
            (ti, BASE, 0x256, 617, ['jb 0x3be5952','mov qword ptr [rbx + 8], rcx',
                                     'mov dx, 0x1a2','jmp 0x3be57aa']),
            (local, 0, 0x252, 612, ['jb 0x257','mov rax, rcx','mov qword ptr [rbx + 8], rax',
                                    'mov dx, 0x1a2','jmp 0x1a'])]:
            actual = [i.mnemonic+' '+i.op_str for a,i in table.items() if start <= a-origin < stop]
            assert actual == expected, 'edge'
        graph(local)

    compare(code)
    for lo, hi, shift in [(0,0x1c0,0),(0x1c6,0x252,4)]:
        equal = sum(code[k] == target[k+shift] for k in range(lo,hi))
        fields = len(mask.intersection(range(lo,hi)))
        print(f'object +{lo:#x} target +{lo+shift:#x} length {hi-lo} raw {equal} relocation {fields} fixed {hi-lo-fields}')
    for a,i in ti.items():
        if i.group(cs.CS_GRP_JUMP) or a in (0x3be57a5,0x3be57aa,0x3be57d5,0x3be57d9,
                0x3be57e2,0x3be57e7,0x3be57f4,0x3be58a1,0x3be594c,0x3be5952,0x3be59e3,0x3be59ec):
            print(hex(a), i.mnemonic, i.op_str)
    for label, offset, reason in [('occupied branch',0x18,'code'),('carry edge',0x253,'edge')]:
        corrupt = bytearray(code)
        corrupt[offset] ^= 1
        try:
            compare(bytes(corrupt))
        except AssertionError as error:
            assert str(error) == reason
            print('rejected',label,hex(offset))
        else:
            raise AssertionError(label)
    print('PASS')


if __name__ == '__main__':
    verify()
