"""RE-012 #3927. Compile the artifact startup, compare node #115 as static data."""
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

import capstone as cs

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = HERE.parent / 'RE-012-i3927-node-runtime-dec25-wave1'
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_compare_115 as U
from unwind_compare_115 import require

START, SIZE = 0x4ec71b0, 2119
FLAGS = ('-Csave-temps -Clink-arg=-Wl,--unresolved-symbols=ignore-all '
         '-Clink-arg=-Wl,--emit-relocs -Clink-arg=-Wl,--no-relax -Cllvm-args=-inline-threshold=239')
USERS = {0x2aeaef0: 0x2aebdc7, 0x2cb6500: 0x2cb73e7}
TEXT = {0x9188e2: b'node-artifact-2', 0x91889f: b'node_artifact',
        0x9188ac: b'initial_index', 0x9188b9: b'node artifact updater'}
NODE = 'node/src/artifact.rs'
LOCATIONS = {0x649dc08: (NODE, 26, 29), 0x649dc20: (NODE, 30, 42),
             0x649dcb0: (NODE, 77, 31), 0x64b6778: ('base/src/data_cache.rs', 97, 9)}


def arrange(harness):
    # Preserve expressions, assign the observed names and line/column positions in the temporary crate.
    manifest = harness/'Cargo.toml'
    manifest.write_text(manifest.read_text().replace('path = "home"', 'path = "node"'))
    (harness/'home').rename(harness/'node')
    path = harness/'node/src/artifact.rs'
    lines = path.read_text().splitlines(keepends=True)
    require('ProfiledRwLock::with_limits' in lines[61] and 'lock.read(' in lines[69], "source line")
    require('data_cache::write(' in lines[27], "source line")
    lines[61] = ' '*15 + lines[61]
    lines[69] = ' '*16 + lines[69]
    lines[27] = ' '*26 + lines[27]
    data = lines[:24]+lines[60:63]+lines[65:98]
    require('lock.read(' in data[31], "source line")
    data = data[:27] + [''.join(data[27:30]).replace('\n',' ')+'\n'] + data[30:]
    require('lock.read(' in data[29], "source line")
    data += ['\n']*(73-len(data)) + lines[24:60] + lines[98:]
    path.write_text(''.join(data))
    path = harness/'base/src/data_cache.rs'
    lines = path.read_text().splitlines(keepends=True)
    require('read_from_file(&path' in lines[30], "source line")
    lines[30] = '\n'*66 + ' '*4 + lines[30]
    path.write_text(''.join(lines))


def prepare(folder):
    harness = folder / 'build/harness'
    shutil.copytree(BASE / 'harness', harness)
    dep = 'RE-001-node115-alt-indexmap-dupkey-visitors'
    (folder / dep).symlink_to(BASE.parent / dep, target_is_directory=True)
    arrange(harness)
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
    unit, = artifacts.glob('*.home-*.home.*-cgu.01.rcgu.o.rcgu.thin-lto-after-pm.bc')
    ir = subprocess.check_output(['llvm-dis', str(unit), '-o', '-'], text=True)
    return ir


def weight(ir):
    """Rank the outer allocation error ahead of the lazy initialization slow path."""
    cond = 'br i1 %197, label %198, label %204, !prof '
    metadata, = re.findall(re.escape(cond) + r'(![0-9]+)', ir)
    first = cond + metadata
    require(ir.count(first) == 1 and '!99999' not in ir, 'branch identity')
    before, after = ir.split(first)
    require('_rjem_malloc(i64 noundef 1800)' in before[-160:] and
            '%197 = icmp eq ptr %196, null' in before[-60:] and
            'handle_alloc_error(i64 noundef 8, i64 noundef 1800)' in after[:240], 'Arc allocation')
    require(metadata + ' = !{!"branch_weights", !"expected", i32 1, i32 2000}' in ir, 'original profile')
    return before + cond + '!99999' + after + (
        '\n!99999 = !{!"branch_weights", !"expected", i32 1, i32 1800}\n')


def compile_ir(ir):
    run = subprocess.run(['llc', '-O3', '-function-sections', '-relocation-model=pic',
                          '-trap-unreachable', '-no-trap-after-noreturn', '-filetype=obj', '-o', '-'],
                         input=ir.encode(), stdout=subprocess.PIPE, check=True)
    obj = U.Object(run.stdout)
    (_, index, offset, size), = [r for r in obj.functions()
                                if any('8artifact5start17h' in name for name in r[0])]
    require(offset == 0 and size == SIZE == len(obj.section(index)), 'compiled extent')
    return obj, index


def symbol(obj, sym, add):
    name, _, section, _, _ = obj.syms[sym]
    label = obj.text(name) or obj.section_name(section)
    label = re.sub(r'17h[0-9a-f]{16}E|\.llvm\.\d+', '', label)
    label = re.sub(r'anon\.[0-9a-f]{32}', 'anon', label)
    return label if add == -4 else f'{label}+{add+4:x}'


def target_bytes(image, section, address, size):
    at = image._offset(section, address)
    return image.data[at:at+size]


def data(obj, sym, add, image, dest):
    _, _, idx, offset, size = obj.syms[sym]
    start = offset + add + 4
    if not idx:
        return {}
    section = obj.section_name(idx)
    if section.startswith('.rodata'):
        if dest in TEXT:
            size = len(TEXT[dest])
        blob = obj.section(idx)[start:start+size]
        require(size and len(blob) == size and blob == TEXT.get(dest, blob) ==
                target_bytes(image, '.rodata', dest, size), 'constant')
        return dict(constant=blob.hex())
    require(section == '.data.rel.ro', 'unexpected data section')
    rel = obj.relocations(idx)
    if dest == 0x649dc38:
        table = struct.pack('<QQQQ', 0, 24, 8, 0)
        require(obj.section(idx)[start:start+32] == table ==
                target_bytes(image, section, dest, 32), 'updater layout')
        for off, callee, part in [(0, 0x4e52300, 'drop_in_place'), (24, 0x4e4cbb0, 'call_once')]:
            kind, ptr, delta = rel[start+off]
            require(kind == 1 and not delta and part in symbol(obj, ptr, -4) and
                    image.slots[dest+off] == hex(callee) and callee in image.fdes, 'updater vtable')
        return dict(updater='0x4e4cbb0', drop='0x4e52300')
    if dest in LOCATIONS:
        path, line, col = LOCATIONS[dest]
        text = path.encode()
        expected = struct.pack('<QQII', 0, len(text), line, col)
    else:
        text = {0x649dbf8: b'node_artifact_2', 0x649dca0: b'node-artifact-2'}[dest]
        expected = struct.pack('<QQ', 0, len(text))
    require(obj.section(idx)[start:start+len(expected)] == expected ==
            target_bytes(image, section, dest, len(expected)), 'descriptor')
    kind, ptr, delta = rel[start]
    _, _, section, base, _ = obj.syms[ptr]
    addr = int(image.slots[dest], 16)
    require(kind == 1 and obj.section(section)[base+delta:base+delta+len(text)] == text ==
            target_bytes(image, '.rodata', addr, len(text)), 'source string')
    return dict(string=text.decode(), location=LOCATIONS.get(dest), pointer=hex(addr))


def external(image, section, slot, name):
    sec = image.secs[section]
    blob = image.data[sec['offset']:sec['offset'] + sec['size']]
    names = list(image._symtab('.dynsym', '.dynstr'))
    require([names[info >> 32][0] for addr, info, a in struct.iter_unpack('<QQq', blob)
             if addr == slot and info & 0xffffffff in (6, 7) and not a] == [name], 'dynamic symbol')


def references(obj, index, bindings, image):
    fields = []
    for off, (kind, sym, add) in sorted(obj.relocations(index).items()):
        name = symbol(obj, sym, add)
        binding = bindings[name]
        dest = int(binding['address'], 16)
        row = dict(offset=off, kind=kind, symbol=name, addend=add, **binding)
        if kind == 2:
            row.update(data(obj, sym, add, image, dest))
        elif kind in (41, 42):
            if name == 'memcpy':
                external(image, '.rela.dyn', dest, name)
            else:
                require(image.slots[dest] == binding['points_to']
                        and int(binding['points_to'], 16) in image.fdes, 'GOT callee')
        else:
            require(kind == 4, 'unexpected relocation')
            if name == '_Unwind_Resume':
                stub = target_bytes(image, '.plt', dest, 6)
                require(stub[:2] == b'\xff\x25', 'resume stub')
                external(image, '.rela.plt', dest+6+struct.unpack('<i', stub[2:])[0], name)
            else:
                require(dest in image.fdes, 'direct callee extent')
        fields.append(row)
    require(set(bindings) == {r['symbol'] for r in fields}, 'binding set')
    return fields


def place(body, fields):
    buf, occupied = bytearray(body), set()
    require(len(body) == SIZE and len(fields) == 73, 'body or field count')
    for r in fields:
        off = r['offset']
        require(2 <= off <= SIZE-4 and not any(body[off:off+4]), 'field')
        occupied.update(range(off, off+4))
        struct.pack_into('<i', buf, off, int(r['address'], 16) - (START + off + 4))
    require(len(occupied) == 292, 'overlapping fields')
    return bytes(buf)


def check(image, doc, body):
    require(doc['target'] == U.SHA256 and doc['start'] == START and image.fdes[START]['end'] == START+SIZE,
            'node extent')
    require(image.slots[0x64e7418] == hex(START), 'loader slot')
    dis = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    for caller, site in USERS.items():
        size = image.fdes[caller]['end'] - caller
        ops = list(dis.disasm(image.body(caller, size), caller))
        require(sum(op.size for op in ops) == size, 'partial caller')
        require([op.address for op in ops if op.bytes[:2] == b'\xff\x15' and op.size == 6
                 and op.address+6+struct.unpack('<i', op.bytes[2:])[0] == 0x64e7418] == [site], 'loader call')
    require(doc['frame'] == frame_record(image.frame(START)), 'unwind')
    placed = place(body, doc['fields'])
    require(placed == image.body(START, SIZE), 'placed bytes')
    return placed


def frame_record(frame):
    return json.loads(json.dumps({k: frame[k] for k in (*U.FIELDS, 'sites')}, default=bytes.hex, sort_keys=True))


def compare(folder, image):
    ir = build(folder)
    bindings = json.loads((HERE / 'bindings.json').read_text())
    obj, idx = compile_ir(weight(ir))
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
    doc['before_profile'] = dict(fields=old_fields, fixed_differences=diff,
                                    frame=frame_record(plain.frame(before, 0)))
    print('node115', U.SHA256, hex(START), SIZE, 'bytes')
    print('before profile', len(diff), 'fixed differences, first', hex(diff[0]))
    print('profiled', SIZE-len(raw), 'raw equal,', SIZE-4*len(fields), 'fixed equal,',
          len(fields), 'relocation fields')
    print('2 callers, 4 Locations, updater vtable, strings, dynamic imports and unwind checked')
    print('placed', len(placed), 'bytes, SHA-256', sha256(placed).hexdigest())
    return {'records.json': (json.dumps(doc, indent=1, sort_keys=True) + '\n').encode(), 'plain.bin': old,
            'body.bin': body, 'placed.bin': placed}


if __name__ == '__main__':
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
        for name, content in compare(Path(tmp), U.load_target()).items():
            require(content == (HERE / name).read_bytes(), 'rebuild drift ' + name)
