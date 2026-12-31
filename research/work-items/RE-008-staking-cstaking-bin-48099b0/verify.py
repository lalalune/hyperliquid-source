"""Compare the complete CStaking byte-sequence rejection body. No registration."""
import importlib.util
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
COMMON = Path('research/work-items/RE-008-staking-jail-weights-3d6f520/census.py')
spec = importlib.util.spec_from_file_location('common', COMMON)
util = importlib.util.module_from_spec(spec)
spec.loader.exec_module(util)
check, sha = util.check, util.sha
MANIFEST = Path('research/work-items/RE-007-i3916-margin-table-u8-reject/Cargo.toml')
NODE = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x48099b0, 0x4809a91
# Object offset, target offset, relocation kind, symbol fragment, target VA.
SITES = [
    (32, 32, 2, 'data.rel.ro', 0x6499748),
    (39, 39, 2, 'data.rel.ro', 0x64978f8),
    (46, 46, 4, 'invalid_length', 0x47d2d20),
    (103, 108, 2, 'anon.', 0x649acb8),
    (125, 130, 9, 'Unexpected', 0x64dfed0),
    (147, 152, 2, 'Display', 0x57a6f70),
    (164, 164, 2, 'anon.', 0x44f07a),
    (174, 174, 4, 'custom', 0x4892290),
    (215, 215, 2, 'anon.', 0x649cef8),
    (221, 221, 9, 'panic_const_add_overflow', 0x64df520),
]
FLAGS = ['--crate-type=cdylib', '-Copt-level=3', '-Coverflow-checks=yes', '-Ccodegen-units=16',
         '-Clto=thin', '-Csave-temps', '-Cllvm-args=-threads=2', '-Cllvm-args=-inline-threshold=225',
         '-Cllvm-args=-import-instr-limit=100']


def build(path, deps, src, tests=False, failure=None, extra=()):
    path.mkdir()
    (path/'probe.rs').write_bytes(src)
    args = ['rustc', '+1.95.0', '--edition=2021', '-L', 'dependency='+str(deps)]
    for name in ('serde', 'rmp_serde'):
        lib, = deps.glob('lib'+name+'-*.rlib')
        args += ['--extern', name+'='+str(lib)]
    if failure is not None:
        (path/'failure.rs').write_bytes(failure)
        subprocess.run(args + ['-Copt-level=3', '-Coverflow-checks=yes', '-Cllvm-args=-threads=2',
                       '-Cembed-bitcode=yes', '--crate-type=rlib', 'failure.rs'], cwd=path, check=True)
        args += ['--extern', 'failure=libfailure.rlib']
    subprocess.run(args + FLAGS + list(extra) + ['probe.rs', '-o', 'lib.so'], cwd=path, check=True)
    if tests:
        subprocess.run(args + ['--test', 'probe.rs', '-o', 'tests'], cwd=path, check=True)
        out = subprocess.check_output(['./tests', '--test-threads=1'], cwd=path, text=True)
        check('2 passed; 0 failed' in out, 'tests')
        print('Rust tests', [line for line in out.splitlines() if line.startswith('test tests::')])
    found = []
    for obj in path.glob('lib.probe.*.rcgu.o'):
        elf = ELFFile(io.BytesIO(obj.read_bytes()))
        table = elf.get_section_by_name('.symtab')
        for sym in table.iter_symbols():
            if sym['st_info']['type'] != 'STT_FUNC' or not sym['st_size'] or '8read_seq17' not in sym.name:
                continue
            sec = elf.get_section(sym['st_shndx'])
            check(sym['st_value'] == 0 and sym['st_size'] == sec.data_size, 'extent')
            fields = []
            for r in elf.get_section_by_name('.rela'+sec.name).iter_relocations():
                ref = table.get_symbol(r['r_info_sym'])
                name = ref.name or elf.get_section(ref['st_shndx']).name
                fields.append((r['r_offset'], r['r_info_type'], r['r_addend'], name))
            found.append((sym.name, sec.data(), fields, util.unwind(elf, sym, table)))
    result, = found
    return result


def place(raw, fields, target, sites=SITES):
    check(len(raw) == len(target) == END-START, 'complete body')
    placed = bytearray(raw)
    for (off, kind, add, name), (src, dst, typ, symbol, va) in zip(fields, sites, strict=True):
        check((off, kind, add) == (src, typ, -4) and symbol in name, 'object field')
        check(raw[src:src+4] == bytes(4), 'nonzero field')
        check(START+dst+4+struct.unpack_from('<i', target, dst)[0] == va, 'node field')
        struct.pack_into('<i', placed, off, va-START-off+add)
    return bytes(placed)


def instructions(data):
    engine = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    engine.detail = True
    rows = []
    for ins in engine.disasm(data, START):
        text = ins.op_str
        if any(o.type == capstone.x86.X86_OP_MEM and o.mem.base == capstone.x86.X86_REG_RIP
               for o in ins.operands):
            text = text.split('[')[0]+hex(ins.address+ins.size+ins.disp)
        rows.append((ins.address-START, ins.mnemonic+' '+text))
    check(sum(i.size for i in engine.disasm(data, START)) == len(data), 'decode')
    return rows


def main():
    binary = Path('artifacts/node/115/hl-node').read_bytes()
    check(sha(binary) == NODE, 'digest')
    elf = ELFFile(io.BytesIO(binary))
    frames = {f['start']: f for f in util.eh_frame_records(binary)[1]}
    frame = frames[START]
    check(frame['end'] == END and frame['lsda'] is None, 'node extent')
    dyn = {a: v for a, k, v in struct.iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data()) if k == 8}

    def read(addr, size):
        for seg in elf.iter_segments():
            delta = addr-seg['p_vaddr']
            if seg['p_type'] == 'PT_LOAD' and 0 <= delta <= seg['p_filesz']-size:
                pos = seg['p_offset']+delta
                return binary[pos:pos+size]
        raise ValueError('unmapped address')

    target = read(START, END-START)
    check(frames[0x49e3700]['end'] == 0x49e5ab2 and
          read(0x49e3d4e, 5) == b'\xe8'+struct.pack('<i', START-0x49e3d53), 'caller')
    check(dyn[0x6499748] == 0x458340 and read(0x458340, 32) == b'struct CStaking with 26 elements'
          and read(0x6499750, 8) == struct.pack('<Q', 32), 'length expectation')
    for ptr, size, align, method in [(0x64978f8, 16, 8, 0x5c4f180), (0x649acb8, 0, 1, 0x4d9c5b0)]:
        check(read(ptr, 24) == struct.pack('<QQQ', 0, size, align) and
              dyn[ptr+24] == method and method in frames, 'Expected vtable')
    check(read(0x4d9c5bb, 14) == bytes.fromhex('488d35')+struct.pack('<i', 0x916728-0x4d9c5c2)
          + bytes.fromhex('ba13000000ffe0') and read(0x916728, 19) == b'struct EpochTracker', 'visitor')
    check(read(0x44f07a, 30) == b'\x0einvalid type: \xc0\x0b, expected \xc0\0', 'format')
    check(dyn[0x64dfed0] == 0x5c4f380 and dyn[0x64df520] == 0x1681da0, 'GOT')
    check(read(0x649cf00, 16) == struct.pack('<QII', 64, 1096, 17) and
          read(dyn[0x649cef8], 64).endswith(b'serde_core/src/de/value.rs'), 'overflow location')
    check(all(x in frames for x in (0x47d2d20, 0x4892290, 0x57a6f70, 0x5c4f380, 0x1681da0)), 'calls')
    src = (HERE/'probe.rs').read_bytes()
    compiler = subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip()
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        root = Path(tmp).resolve()
        env = dict(os.environ, CARGO_HOME=str(root/'home'), CARGO_TARGET_DIR=str(root/'build'),
                   RUSTFLAGS='-Cembed-bitcode=yes')
        env.pop('CARGO_ENCODED_RUSTFLAGS', None)
        subprocess.run(['cargo', '+1.95.0', 'build', '--offline', '--release', '--locked', '-j4',
                        '--manifest-path', MANIFEST, '-p', 'rmp-serde', '-p', 'serde'], env=env, check=True)
        deps = root/'build/release/deps'
        primary = build(root/'a', deps, src, True)
        check(primary == build(root/'b', deps, src), 'double build')
        altered = src.replace(b'stakes: EpochTracker,', b'stakes: u8,')
        check(altered != src, 'first field')
        negative = build(root/'c', deps, altered)
    name, raw, fields, (cie, fde, lsda) = primary
    check(raw != negative[1], 'byte-accepting first field')
    placed = place(raw, fields, target)
    eh = elf.get_section_by_name('.eh_frame')
    tc, tf = [util.record(binary, eh['sh_offset']+frame[k]-eh['sh_addr']) for k in ('cie', 'fde')]
    check(not lsda and cie == tc and fde[12:].rstrip(bytes(1)) == tf[12:].rstrip(bytes(1)), 'CFI')
    mismatches = [i for i, (x, y) in enumerate(zip(placed, target)) if x != y]
    check(mismatches and min(mismatches) >= 90 and max(mismatches) < 161, 'unexpected schedule')
    left, right = instructions(placed), instructions(target)
    def split(rows):
        moved, = [o for o, i in rows if i == 'lea rdi, [rsp + 0x60]']
        return moved, [i for o, i in rows if o != moved]
    a, left_rest = split(left)
    b, right_rest = split(right)
    check((a, b) == (156, 90) and left_rest == right_rest, 'instruction difference')
    for bad in (target[1:], read(START+1, len(raw)), target[:32]+bytes(4)+target[36:]):
        try:
            place(raw, fields, bad)
        except ValueError:
            continue
        raise ValueError('corrupt target accepted')
    text = elf.get_section_by_name('.text')
    starts = [f['start'] for f in frames.values() if f['end']-f['start'] == len(raw)
              and text['sh_addr'] <= f['start'] < text['sh_addr']+text['sh_size']]
    skip = {i for field in fields for i in range(field[0], field[0]+4)}
    def score(other):
        return sum(x != y and i not in skip for i, (x, y) in enumerate(zip(raw, other)))
    peers = sorted((score(read(va, len(raw))), hex(va)) for va in starts)
    check(len(peers) == 112 and peers[0] == (36, hex(START)) and peers[1][0] > 36, 'nearest FDE')
    print('Same-size FDEs', len(peers), 'nearest by differences outside object fields', peers[:3])
    report = dict(peer_scores=peers, node=NODE, frame=frame, compiler=compiler, flags=FLAGS, source=sha(src),
                  lock=sha(MANIFEST.with_name('Cargo.lock').read_bytes()), symbol=name, raw=raw.hex(),
                  fields=fields, sites=SITES, target=target.hex(), placed=placed.hex(), mismatch=mismatches,
                  raw_equal=sum(x == y for x, y in zip(raw, target)), instructions=left, node_instructions=right,
                  cie=cie.hex(), fde=fde.hex(), node_cie=tc.hex(), node_fde=tf.hex(),
                  control_size=len(negative[1]), control_sha=sha(negative[1]))
    output = HERE/'comparison.json'
    data = (json.dumps(report, indent=2, sort_keys=True)+'\n').encode()
    if sys.argv[1:] == ['--write']:
        output.write_bytes(data)
    check(output.read_bytes() == data, 'replay')
    print(NODE, compiler)
    print('0x48099b0 raw', report['raw_equal'], 'placed', len(raw)-len(mismatches), 'of', len(raw),
          'instructions', len(left), 'control', len(negative[1]))
    print('Unmatched. Two builds, CFI, data references, semantic and corruption controls passed.')


if __name__ == '__main__':
    main()
