"""Run from repository root. Static ELF and object data only."""
import csv
import json
import os
import struct
import subprocess
from hashlib import sha256
from pathlib import Path

import capstone as cs
import elftools
from capstone.x86_const import X86_OP_IMM, X86_OP_REG, X86_OP_MEM
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
packet = Path(__file__).resolve().parent
target = Path('artifacts/node/115/hl-node')
blob = target.read_bytes()
digest = sha256(blob).hexdigest()
assert digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print('node115', digest, 'capstone', cs.__version__, 'elftools', elftools.__version__)
elf = ELFFile(target.open('rb'))
assert b'1.95.0 (59807616e 2026-04-14)' in elf.get_section_by_name('.comment').data()
path = b'/home/ubuntu/hl/code_Mainnet/z_vendor/rand_chacha-0.3.1/src/guts.rs'
assert blob[0x43f6e0:0x43f6e0+len(path)] == path
rela = {off: add for off, kind, add in struct.iter_unpack('<QQq',
        elf.get_section_by_name('.rela.dyn').data()) if kind == 8}
assert (rela[0x64dfa60], rela[0x64dfa68]) == (0x6500098, 0x5cadd50)
for loc, col in [(0x64bd758, 31), (0x64bd770, 30)]:
    assert rela[loc] == 0x43f6e0
    assert struct.unpack_from('<QII', blob, loc-0x2000+8) == (len(path), 243, col)

build = Path('work/rand-chacha-proof').resolve()
print(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip())
subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked',
                '-j2', '--manifest-path', str(packet/'Cargo.toml'), '--target-dir', str(build)],
               env=dict(os.environ, RUSTFLAGS='-Csave-temps'), check=True)
objects = {}
for obj in (build/'release/deps').glob('rand_chacha*.o'):
    with obj.open('rb') as stream:
        source = ELFFile(stream)
        for sec in source.iter_sections():
            if sec.name.startswith('.text.') and '4guts' in sec.name:
                rs = source.get_section_by_name('.rela'+sec.name)
                fields = [(r['r_offset'], r['r_info_type']) for r in rs.iter_relocations()] if rs else []
                objects[sha256(sec.data()).hexdigest()] = sec.data(), fields, sec.name

init = 0x5bb99e0
registry = json.loads(Path('research/byte-windows/dep-vendored-crates-01.json').read_text())
rows = {x['start']: x for x in registry['windows'] if init <= x['start'] < 0x5bbb994}
assert len(rows) == 6
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
code = {}
with open('work/index/node-115-fde.tsv') as f:
    index = {int(x['start_va'],16): x for x in csv.DictReader(f, delimiter='\t')
             if x['start_va'].startswith('0x5bb')}
for va in sorted([0x5bb9340, 0x5bb9850, *rows]):
    record = index[va]
    fde = int(record['fde_va'],16)
    delta, size = struct.unpack_from('<iI', blob, fde+8)
    assert fde+8+delta == va and va+size == int(record['end_va'],16)
    body = blob[va-4096:va-4096+size]
    ins = list(md.disasm(body, va))
    assert sum(i.size for i in ins) == size
    code.update((i.address, i) for i in ins)
    if va in rows:
        row = rows[va]
        src = row['source']
        assert row['end'] == va+size
        linked = Path(src['path']).read_bytes()[src['offset']:src['offset']+size]
        assert linked == body
        key = row['prior_candidate']['source']['body_sha256']
        raw, fields, name = objects[key]
        assert len(raw) == size and ('init_chacha8impl_avx' if va == init else 'refill_wide') in name
        mask = {j for off, kind in fields for j in range(off,off+4)}
        assert all(k in (2,4,9) for _, k in fields)
        diff = {j for j in range(size) if body[j] != raw[j]}
        assert diff <= mask
        print(hex(va), size, key, 'rel32', len(fields), 'raw_diff', len(diff), 'outside', len(diff-mask))
    else:
        offset = 0 if va == 0x5bb9340 else 1254
        prior = packet.parent/'RE-002-node115-rand-link/linked-code.bin'
        assert body == prior.read_bytes()[offset:offset+size]
        print('caller', hex(va), size, sha256(body).hexdigest())

assert [a for a,i in code.items() if i.mnemonic == 'call' and i.operands[0].type == X86_OP_IMM
        and i.operands[0].imm == init] == [0x5bb9423, 0x5bb9964]

# Byte tokens above 255 distinguish every input byte from every constant.
seed = tuple(range(256, 288))
stack = 0x100000
state = 0x200000
nonce = 0x459348
cases = [(0x5bb93b2, 0x70, 0x5bb9445, stack+64),
         (0x5bb98e7, 0, 0x5bb9990, state)]


def trace(case, cached, feature, instructions=code, literal=blob[nonce:nonce+8]):
    pc, offset, stop, out = case
    regs = dict(rsp=stack, r14=state, rip=0)
    memory = {}
    edges = []
    calls = []
    flag = 0x4000 if feature else 1

    def store(address, data):
        memory.update(enumerate(data, address))

    def load(address, width):
        return tuple(memory[address+j] for j in range(width))

    def address(op):
        m = op.mem
        return m.disp + (regs[i.reg_name(m.base)] if m.base else 0) + (
            regs[i.reg_name(m.index)]*m.scale if m.index else 0)

    def reg(op):
        name = i.reg_name(op.reg)
        return {'eax': 'rax', 'ecx': 'rcx', 'r9d': 'r9'}.get(name, name)

    def read(op):
        if op.type == X86_OP_IMM:
            return op.imm
        if op.type == X86_OP_REG:
            return regs[reg(op)]
        assert op.type == X86_OP_MEM
        data = load(address(op), op.size)
        return data if op.size >= 16 else int.from_bytes(bytes(data), 'little')

    store(stack+offset, seed)
    store(state+48, tuple(range(8)))
    store(nonce, literal)
    store(0x64dfa60, rela[0x64dfa60].to_bytes(8, 'little'))
    store(0x6500098, (flag if cached else 0).to_bytes(8, 'little'))
    for _ in range(100):
        if pc == stop:
            if out == state:
                assert load(state+56, 8) == tuple(range(8))
            assert load(out, 48) == seed + (0,)*16, 'state mismatch'
            assert calls == ([] if cached else [0x5cadd50]) + ([init] if feature else [])
            return ' '.join(map(hex, edges))
        i = instructions[pc]
        op = i.mnemonic
        args = i.operands
        pc += i.size
        regs['rip'] = pc
        if op in ('mov', 'movaps', 'vmovups', 'lea'):
            dst, src = args
            val = address(src) if op == 'lea' else read(src)
            if dst.type == X86_OP_REG:
                regs[reg(dst)] = val
            else:
                data = val if isinstance(val, tuple) else val.to_bytes(dst.size, 'little')
                assert len(data) == dst.size
                store(address(dst), data)
        elif op in ('xor', 'xorps'):
            assert args[0].reg == args[1].reg
            regs[reg(args[0])] = 0 if op == 'xor' else (0,)*16
        elif op in ('test', 'cmp', 'sub'):
            a, b = map(read, args)
            zf = (a & b) == 0 if op == 'test' else a == b
            cf = op != 'test' and a < b
            if op == 'sub':
                regs[reg(args[0])] = (a-b) % (1 << 64)
        elif op in ('je', 'jne', 'jb', 'jmp'):
            if {'je': zf, 'jne': not zf, 'jb': cf, 'jmp': True}[op]:
                pc = read(args[0])
                edges.append(pc)
        elif op == 'call':
            if args[0].type == X86_OP_MEM:
                assert address(args[0]) == 0x64dfa68
                calls.append(rela[address(args[0])])
                regs['rax'] = flag
            else:
                assert read(args[0]) == init
                calls.append(init)
                resume, pc = pc, init
            edges.append(i.address)
        elif op == 'ret':
            pc = resume
        elif op in ('push', 'pop', 'vzeroupper'):
            # Helper scratch below caller stack and dead register effects.
            assert init <= i.address < init+113
        else:
            raise ValueError((hex(i.address), op))
    raise ValueError('no join')


for case in cases:
    for hot in (False, True):
        for avx in (False, True):
            print(hex(case[0]), 'cached', hot, 'avx', avx, 'taken/calls', trace(case, hot, avx))

# Redirect the inline second load to duplicate the first seed half.
site = 0x5bb93e9
bad = bytearray(code[site].bytes)
assert bad[-1] == 80
bad[-1] = 64
changed = dict(code)
changed[site] = next(md.disasm(bytes(bad), site))
for label, avx, options in [('load', False, dict(instructions=changed)),
                            ('nonce', True, dict(literal=b'\x01'+bytes(7)))]:
    try:
        trace(cases[0], True, avx, **options)
    except AssertionError as err:
        assert str(err) == 'state mismatch'
        print('rejected', label, type(err).__name__, str(err))
    else:
        raise ValueError('accepted corruption')
