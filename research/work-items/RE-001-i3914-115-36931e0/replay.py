"""Static, object-only RE-001 #3914 comparison. Run from repository root."""
import hashlib
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BASE = 0x36931e0
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def check(ok, detail):
    if not ok:
        raise ValueError(detail)


def digest(body):
    return hashlib.sha256(body).hexdigest()


def target():
    with open('artifacts/node/115/hl-node', 'rb') as f:
        check(hashlib.file_digest(f, 'sha256').hexdigest() == SHA, 'target')
        print('RE-001 #3914 node #115', SHA, flush=True)
        elf = ELFFile(f)
        text = elf.get_section_by_name('.text')
        check(text['sh_addr'] - text['sh_offset'] == 4096, 'text mapping')
        bodies = []
        for off, va, size in [(0xe003d4, BASE, 902), (0x12145cc, 0x37ccd60, 551),
                              (0xed0f68, 0x455b7b0, 284)]:
            f.seek(off)
            record = f.read(16)
            length, cie, delta, extent = struct.unpack('<IIiI', record)
            check(length >= 12 and off + 8 + delta == va and extent == size, 'FDE')
            f.seek(off + 4 - cie)
            check(f.read(8)[4:] == bytes(4), 'CIE')
            f.seek(va - 4096)
            body = f.read(size)
            print('FDE', hex(off), record.hex(), hex(va), size, digest(body), flush=True)
            bodies.append(body)
        return bodies


def decode(body, va):
    rows = {a: (m, op) for a, n, m, op in md.disasm_lite(body, va)}
    check(sum(i.size for i in md.disasm(body, va)) == len(body), 'partial decode')
    return rows


def build(src, level):
    with tempfile.TemporaryDirectory() as d:
        path = Path(d)
        (path / 'probe.rs').write_text(src)
        subprocess.run(['rustup', 'run', '1.95.0', 'rustc', '--crate-type=lib',
                        '--target=x86_64-unknown-linux-gnu', '--emit=obj',
                        '-Copt-level=' + level, 'probe.rs'], cwd=d, check=True)
        with (path / 'probe.o').open('rb') as obj:
            sections = [s for s in ELFFile(obj).iter_sections()
                        if s.name.startswith('.text.')]
            for s in sections:
                print(s.name, len(s.data()), digest(s.data()), flush=True)
            return next(s.data() for s in sections if s.name == '.text.join')


# Target VA, exclusive end, offset within .text.join
runs = [(0x3693320, 0x3693327, 0x184), (0x369337a, 0x3693398, 0x1db),
        (0x36933a0, 0x36933cb, 0x200), (0x36933ed, 0x36933f5, 0x24d),
        (0x3693420, 0x369343e, 0x27f), (0x3693440, 0x3693447, 0x100)]


def compare(body, obj):
    a, b = decode(body, BASE), decode(obj, 0)
    for start, end, pos in runs:
        n = end - start
        check(start in a and end in a and pos in b and pos+n in b, 'alignment')
        left = body[start-BASE:end-BASE]
        right = obj[pos:pos+n]
        print(hex(start), hex(pos), n, left.hex(), right.hex(), left == right, flush=True)
        check(left == right, 'raw run')
    # Every non-padding instruction of the inline tree descent, including
    # both leaf misses, translated to the corresponding loop or hit block.
    edges = {0x36932e0: 0x144, 0x3693380: 0x1e1, 0x36933a0: 0x200,
             0x36933e0: 0x240, 0x36933ed: 0x24d, 0x3693440: 0x100}
    def scan(rows, begin, end, mapping):
        result = []
        for pc, (name, arg) in rows.items():
            if begin <= pc < end and name != 'nop':
                if name.startswith('j'):
                    arg = hex(mapping[int(arg, 16)])
                result.append((name, arg))
        return result
    before = scan(a, 0x369337a, 0x36933f7, edges)
    after = scan(b, 0x1db, 0x257, {i:i for i in edges.values()})
    check(before == after, 'tree descent')
    print('tree instructions', len(before), 'equal after branch mapping and nop removal', flush=True)


body, tree, ring = target()
for data, va, pcs in [(body, BASE, None),
                      (tree, 0x37ccd60, [0x37ccf31, 0x37ccf35, 0x37ccf3b, 0x37ccf42]),
                      (ring, 0x455b7b0, [0x455b81c, 0x455b820, 0x455b824, 0x455b88c, 0x455b890])]:
    rows = decode(data, va)
    if pcs is None:
        pcs = [pc for pc, (m, _) in rows.items() if m == 'call']
        check([rows[p][1] for p in pcs[:3]] == ['0x37ccd60','0x455b7b0','0x4215360'], 'calls')
    for pc in pcs:
        print(hex(pc), *rows[pc], flush=True)
src = (HERE / 'probe.rs').read_text()
print('opt 3', flush=True)
initial = build(src, '3')
print('opt 2', flush=True)
obj = build(src, '2')
check(build(src, '2') == obj, 'repeat')
for label, code in [('opt3', initial), ('opt2', obj)]:
    print(label, 'complete body equality', code == body, flush=True)
    print(label, 'runs present', [body[a-BASE:b-BASE] in code for a,b,p in runs], flush=True)
compare(body, obj)
for old, new, index in [('u64; 22','u64; 21',0), ('u64; 4','u64; 5',1),
                        ('Key = u64','Key = i64',2)]:
    bad = build(src.replace(old, new), '2')
    lo, hi, _ = runs[index]
    check(body[lo-BASE:hi-BASE] not in bad, new)
    print(new, 'lost', hex(lo), flush=True)
