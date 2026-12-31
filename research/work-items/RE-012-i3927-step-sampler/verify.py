"""RE-012 #3927. Compile the step-key sampler, compare node #115 as static data."""
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import textwrap

import capstone as cs

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = HERE.parent / 'RE-012-i3927-node-runtime-dec25-wave2'
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_compare_115 as U
from unwind_compare_115 import require

START, SIZE = 0x5b2a130, 2353
PATH = 'node/src/group_and_seq_sampler.rs'
USERS = {0x54864a0: [0xa4], 0x5a06600: [0x1ec, 0x529, 0x811, 0x124c]}
FLAGS = ('-Csave-temps -Clink-arg=-Wl,--unresolved-symbols=ignore-all '
         '-Clink-arg=-Wl,--emit-relocs -Clink-arg=-Wl,--no-relax')


def prepare(folder):
    """Use only the existing MIT harness, its lock and local vendor trees."""
    harness = folder / 'build/harness'
    shutil.copytree(BASE / 'harness', harness)
    path = harness / PATH
    source = path.read_text()
    start = source.index('            for row in samples {')
    end = source.index('\n            }\n', start) + len('\n            }\n')
    source = source[:start] + textwrap.indent((HERE / 'minimum.rs.in').read_text(), ' '*12) + source[end:]
    # Reproduce the observed Location as source coordinates, including the column of record().
    source = source.replace('self.observer(key, false).record(', 'self.observer(key, false)\n        .record(')
    lineno, = [n for n, line in enumerate(source.splitlines(), 1) if '.record(' in line]
    require(lineno <= 169, 'record call line')
    path.write_text('\n' * (169 - lineno) + source)
    return harness


def build(folder):
    harness = prepare(folder)
    home = folder / 'home'
    home.mkdir()
    env = {k: v for k, v in os.environ.items() if not k.startswith(('CARGO_PROFILE', 'CARGO_ENCODED'))}
    env.update(CARGO_HOME=str(home), RUSTFLAGS=FLAGS, CARGO_BUILD_JOBS='3')
    cmd = ['cargo', '+1.95.0', 'build', '--quiet', '--release', '--offline', '--locked',
           '--target', 'x86_64-unknown-linux-gnu', '--target-dir', str(folder / 't')]
    run = subprocess.run(cmd, cwd=harness, env=env, stderr=subprocess.PIPE)
    if run.returncode:
        sys.stderr.buffer.write(run.stderr)
        run.check_returncode()
    artifacts = folder / 't/x86_64-unknown-linux-gnu/release/deps'
    unit, = artifacts.glob('*.node-*.node.*-cgu.1.rcgu.o.rcgu.thin-lto-after-pm.bc')
    ir = subprocess.check_output(['llvm-dis', str(unit), '-o', '-'], text=True)
    return ir


def schedule(ir):
    """Sink only the next-row pointer calculation past the second pair of loads."""
    functions = [f for f in ir.split('\ndefine ') if '6sample17h' in f.splitlines()[0]
                 and 'range(i8 0, 6)' in f.splitlines()[0]]
    require(len(functions) == 1, 'step specialization')
    fn = functions[0].split('\n}')[0]
    group = '''  %449 = getelementptr inbounds nuw i8, ptr %434, i64 32
  %450 = load i64, ptr %436, align 8, !noalias !305, !noundef !11
  %451 = getelementptr inbounds nuw i8, ptr %434, i64 24
  %452 = load i8, ptr %451, align 8, !range !214, !noalias !305, !noundef !11'''
    require(fn.count(group) == 1 and ir.count(fn) == 1, 'unrolled sample pair')
    lines = group.splitlines()
    moved = fn.replace(group, '\n'.join(lines[1:] + lines[:1]))
    # LLVM textual IR requires consecutive unnamed value numbers.
    rename = {'449': '452', '450': '449', '451': '450', '452': '451'}
    moved = re.sub(r'%(449|450|451|452)\b', lambda m: '%' + rename[m[1]], moved)
    return ir.replace(fn, moved)


def compile_ir(ir):
    run = subprocess.run(['llc', '-O3', '-function-sections', '-relocation-model=pic',
                          '-filetype=obj', '-o', '-'], input=ir.encode(), stdout=subprocess.PIPE, check=True)
    obj = U.Object(run.stdout)
    (_, index, offset, size), = [r for r in obj.functions()
                                if any('6sample17h' in name for name in r[0]) and r[3] == SIZE]
    require(offset == 0 and len(obj.section(index)) == size, 'compiled extent')
    return obj, index


def data(obj, sym, image, dest):
    _, _, idx, off, _ = obj.syms[sym]
    section = obj.section_name(idx)
    if section == '.data.rel.ro':
        # The path pointer is relocated, unlike the length, line and column.
        at = image._offset(section, dest)
        location = obj.section(idx)[off:off+24]
        require(location == image.data[at:at+24] == struct.pack('<QQII', 0, len(PATH), 169, 10),
                'observer Location')
        kind, ptr, add = obj.relocations(idx)[off]
        require(kind == 1 and add == 0, 'path relocation')
        _, _, strings, start, _ = obj.syms[ptr]
        address = int(image.slots[dest], 16)
        pos = image._offset('.rodata', address)
        require(obj.section(strings)[start:start+len(PATH)] == image.data[pos:pos+len(PATH)]
                == PATH.encode(), 'observer path')
        return dict(path=PATH, path_address=hex(address), line=169, column=10)
    size = {'.rodata.cst16': 16, '.rodata.cst8': 8}[section]
    at = image._offset('.rodata', dest)
    constant = obj.section(idx)[off:off+size]
    require(len(constant) == size and constant == image.data[at:at+size], 'floating constant')
    return dict(constant=constant.hex())


def symbol(obj, sym):
    name, _, section, _, _ = obj.syms[sym]
    return obj.text(name) or obj.section_name(section)


def references(obj, index, bindings, image):
    fields = []
    for off, (kind, sym, add) in sorted(obj.relocations(index).items()):
        name = symbol(obj, sym)
        require(name in bindings and add == -4, 'unbound reference')
        binding = bindings[name]
        dest = int(binding['address'], 16)
        row = dict(offset=off, kind=kind, symbol=name, addend=add, **binding)
        if kind == 2:
            row.update(data(obj, sym, image, dest))
        elif kind in (41, 42):
            require(image.slots[dest] == binding['points_to']
                    and int(binding['points_to'], 16) in image.fdes, 'GOT binding')
        else:
            require(kind == 4, 'unexpected relocation')
            if name == '_Unwind_Resume':
                pos = image._offset('.plt', dest)
                require(image.data[pos:pos+2] == b'\xff\x25', 'resume stub')
                slot = dest + 6 + struct.unpack_from('<i', image.data, pos+2)[0]
                sec = image.secs['.rela.plt']
                blob = image.data[sec['offset']:sec['offset'] + sec['size']]
                names = list(image._symtab('.dynsym', '.dynstr'))
                require([names[info >> 32][0] for addr, info, a in struct.iter_unpack('<QQq', blob)
                         if addr == slot and info & 0xffffffff == 7 and not a] == [name], 'resume slot')
            else:
                require(dest in image.fdes, 'direct callee extent')
        fields.append(row)
    require(set(bindings) == {r['symbol'] for r in fields} and len(bindings) == 23, 'binding set')
    return fields


def place(body, fields):
    buf = bytearray(body)
    occupied = set()
    require(len(body) == SIZE and len(fields) == 30, 'body or field count')
    for r in fields:
        off, kind = r['offset'], r['kind']
        require(3 <= off <= SIZE-4 and r['addend'] == -4 and body[off:off+4] == bytes(4), 'field')
        if kind != 2:
            op = {4: b'\xe8', 41: b'\xff\x15', 42: b'\x4c\x8b\x25'}[kind]
            require(body[off-len(op):off] == op, 'opcode')
        occupied.update(range(off, off+4))
        struct.pack_into('<i', buf, off, int(r['address'], 16) + r['addend'] - START - off)
    require(len(occupied) == 120, 'overlapping fields')
    return bytes(buf)


def check(image, doc, body):
    require(doc['target'] == U.SHA256 and doc['start'] == START and image.fdes[START]['end'] == START+SIZE,
            'node extent')
    target = image.body(START, SIZE)
    dis = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    for caller, offsets in USERS.items():
        size = image.fdes[caller]['end'] - caller
        ops = list(dis.disasm(image.body(caller, size), caller))
        require(sum(op.size for op in ops) == size, 'partial caller')
        require([op.address-caller for op in ops if op.mnemonic == 'call'
                 and op.op_str == hex(START)] == offsets, 'step caller')
    require(doc['frame'] == frame_record(image.frame(START)), 'unwind')
    placed = place(body, doc['fields'])
    require(placed == target, 'placed bytes')
    return placed


def frame_record(frame):
    return json.loads(json.dumps({k: frame[k] for k in (*U.FIELDS, 'sites')}, default=bytes.hex, sort_keys=True))


def compare(folder, image):
    ir = build(folder)
    bindings = json.loads((HERE / 'bindings.json').read_text())
    obj, idx = compile_ir(schedule(ir))
    fields = references(obj, idx, bindings, image)
    body = obj.section(idx)
    target = image.body(START, SIZE)
    raw = [i for i in range(SIZE) if body[i] != target[i]]
    doc = dict(target=U.SHA256, start=START, fields=fields, frame=frame_record(obj.frame(idx, 0)),
               raw_differences=raw, callers={hex(k): v for k, v in USERS.items()})
    placed = check(image, doc, body)
    plain, before = compile_ir(ir)
    old = plain.section(before)
    old_fields = references(plain, before, bindings, image)
    occupied = {i for r in old_fields for i in range(r['offset'], r['offset'] + 4)}
    diff = [i for i in range(SIZE) if i not in occupied and old[i] != target[i]]
    doc['before_scheduling'] = dict(fields=old_fields, fixed_differences=diff,
                                    frame=frame_record(plain.frame(before, 0)))
    print('node115', U.SHA256, hex(START), SIZE, 'bytes')
    print('before scheduling', len(diff), 'fixed differences, first', hex(diff[0]))
    print('scheduled', SIZE-len(raw), 'raw equal,', SIZE-4*len(fields), 'fixed equal,',
          len(fields), 'relocation fields')
    print('5 call sites, 23 bindings, four constants, observer Location and unwind checked')
    print('placed', len(placed), 'bytes, SHA-256', sha256(placed).hexdigest())
    return {'records.json': (json.dumps(doc, indent=1, sort_keys=True) + '\n').encode(), 'plain.bin': old,
            'body.bin': body, 'placed.bin': placed}


if __name__ == '__main__':
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
        for name, content in compare(Path(tmp), U.load_target()).items():
            require(content == (HERE / name).read_bytes(), 'rebuild drift ' + name)
