"""Check complete compiler sections, with placements fixed by earlier independent packets."""
import json
import runpy
import subprocess
import sys
from pathlib import Path

root = Path(__file__).resolve().parent.parent
w = Path(sys.argv[1])
c = runpy.run_path(str(root/'start-tracker/check.py'))['c']
digest = c['digest']
windows = []


def run(*args):
    return subprocess.check_output(args, text=True)


def body(obj, section, name, start, size, refs):
    assert c['frames'][start] == start + size
    target = c['get'](start, size)
    print(name, hex(start), hex(start + size), digest(target))
    for i in c['decode'](start, size):
        print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str or '-')
    run('objcopy', '-O', 'binary', '-j', section, obj, w/'raw')
    raw = (w/'raw').read_bytes()
    assert len(raw) == size
    print(run('objdump', '-drw', '-Mintel', '-j', section, obj).split('Disassembly')[1])
    lines = run('objdump', '-r', '-j', section, obj).split('OFFSET')[1].splitlines()[1:]
    placed = bytearray(raw)
    records = []
    for r, line in zip(refs, filter(str.strip, lines), strict=True):
        offset, kind, expr = line.split()
        off = int(offset, 16)
        symbol, delta = expr.rsplit('-', 1)
        assert int(delta, 16) == 4 and r['role'] in symbol
        assert off == r['source_offset'] and kind == r['kind']
        if r['role'] == '4push':
            assert symbol == push and int(r['target'], 16) == 0x4ecb990
        opcode = b'\xe8' if kind == 'R_X86_64_PLT32' else b'\xff\x15'
        assert raw[off-len(opcode):off+4] == opcode + bytes(4)
        dest = int(r['target'], 16)
        value = dest - 4 - (start + off)
        placed[off:off+4] = value.to_bytes(4, 'little', signed=True)
        records.append(dict(source_offset=off, kind=kind, symbol=symbol, addend=-4,
                            target=dest, displacement=value, width=4))
    assert placed == target
    for j in range(size):
        bad = bytearray(target)
        bad[j] ^= 1
        assert placed != bad
    equal = sum(a == b for a, b in zip(raw, target))
    print(name, 'raw equal', equal, 'placed equal and mutations rejected', size)
    filename = name+'.hex'
    (w/filename).write_text(raw.hex()+'\n', encoding="utf-8")
    windows.append(dict(label=name, component='orderbook', dependency='alloc' if size == 446 else None,
                        target_sha256=digest(c['data']), start=start, end=start+size,
                        source_file=filename, source_offset=0, source_body_sha256=digest(raw),
                        source_sha256=digest((d/'joined.rs').read_bytes()), target_body_sha256=digest(target),
                        raw_equal_positions=equal, placed_equal_positions=size, relocations=records))
    return raw


for variant in ('narrow', 'wide'):
    d = w/variant
    archive = d/'a/libjoined.rlib'
    print(variant, digest(archive.read_bytes()))
    subprocess.run(['ar', 'x', 'libjoined.rlib'], cwd=archive.parent, check=True)
    symbols = [(o, line.split()) for o in sorted(archive.parent.glob('*.o'))
               for line in run('objdump', '-t', o).splitlines() if ' F ' in line]
    owner, = [o for o, s in symbols if s[-1] == 'start']
    (child, sym), = [(o, s) for o, s in symbols if 'BinaryHeap' in s[-1] and '4push' in s[-1]]
    push = sym[-1]
    assert sym[1:3] == ['g', 'F'] and int(sym[0],16) == 0 and int(sym[4],16) == 446
    ref, = json.loads((root/f'start-stores/{variant}.json').read_text(encoding="utf-8"))
    refs = ref['references']
    assert refs[3]['role'] == 'enqueue'
    refs[3]['role'] = '4push'
    body(owner, '.text.start', variant, ref['start'], 661, refs)
    heap = body(child, sym[3], variant+'-push', 0x4ecb990, 446, [
        dict(role=role, kind='R_X86_64_GOTPCREL', target=slot, source_offset=off)
        for role, slot, off in [('grow_one','0x64e5c18',34), ('memcmp','0x64dfb50',336)]])
    assert heap.hex() == (w/'narrow-push.hex').read_text(encoding="utf-8").strip()
(w/'windows.json').write_text(json.dumps(windows, indent=2)+'\n', encoding="utf-8")
