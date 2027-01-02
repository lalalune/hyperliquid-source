"""RE-002 i11387, static comparison of real hl-node dependency objects."""
import csv
import json
import re
import struct
import subprocess
import tempfile
from hashlib import sha256
from pathlib import Path

import capstone

assert __debug__
node = Path('artifacts/node/115/hl-node')
image = node.read_bytes()
digest = sha256(image).hexdigest()
assert digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print('RE-002 #115', digest)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def run(*args):
    return subprocess.check_output(args, text=True)


for tool in ('python3', 'cargo', 'rustc', 'objdump', 'readelf', 'ar'):
    print(run(tool, '--version').splitlines()[0])
print('capstone', capstone.__version__)
sections = run('readelf', '-WS', node)
for name, va, off in [('.text', 0x1419300, 0x1418300), ('.eh_frame', 0xca6ed8, 0xca6ed8),
                      ('.gcc_except_table', 0x16c2c0, 0x16c2c0)]:
    assert f'{name} ' in sections and re.search(re.escape(name)+rf' +PROGBITS +{va:016x} {off:x} ', sections)
rel = run('readelf', '-Wr', node).splitlines()
with open('work/index/node-115-fde.tsv') as f:
    rows = list(csv.DictReader(f, delimiter='\t'))


def frame(va):
    row, = [r for r in rows if int(r['start_va'], 16) <= va < int(r['end_va'], 16)]
    p = int(row['fde_va'], 16)
    delta, size = struct.unpack_from('<iI', image, p+8)
    start = p+8+delta
    assert (start, start+size) == (int(row['start_va'], 16), int(row['end_va'], 16))
    print('FDE', hex(p), hex(start), hex(start+size), image[p:p+17].hex())
    return p, start, image[start-4096:start-4096+size]


def caller(site, dst, slot=None):
    if slot:
        record, = [s for s in rel if s.startswith(f'{slot:016x} ') and
                   'R_X86_64_RELATIVE' in s and s.endswith(f' {dst:x}')]
        print(record)
    _, start, data = frame(site)
    ins, = [i for i in md.disasm(data, start) if i.address == site]
    assert ins.bytes[:-4] == (b'\xff\x15' if slot else b'\xe8')
    assert site+ins.size+int.from_bytes(ins.bytes[-4:], 'little', signed=True) == (slot or dst)
    print('caller', hex(site), ins.bytes.hex(), '->', hex(dst))


def build(tmp):
    args = ['cargo', 'build', '--locked', '--offline', '--manifest-path',
            'src/hl-node/Cargo.toml', '-p', 'mio', '--release', '--lib', '-j2', '--target-dir']
    print(*args, 'TEMP')
    subprocess.run([*args, tmp], check=True)
    fp, = sorted((tmp/'release/.fingerprint').glob('mio-*/lib-mio.json'))
    features = json.loads(json.loads(fp.read_text())['features'])
    assert features == ['net', 'os-ext', 'os-poll']
    print('features', features)
    for name in ('mio-1.2.5', 'libc-0.2.191'):
        dep, = sorted((tmp/'release/deps').glob(name.split('-')[0]+'-*.d'))
        assert '/vendor/'+name+'/' in dep.read_text()
        print(name)
    lib, = sorted((tmp/'release/deps').glob('libmio-*.rlib'))
    for member in run('ar', 't', lib).splitlines():
        if member.endswith('.o'):
            obj = tmp/member
            obj.write_bytes(subprocess.check_output(['ar', 'p', lib, member]))
            yield obj


def parts(obj):
    return {w[1]: (int(w[5], 16), int(w[2], 16))
            for line in run('objdump', '-h', obj).splitlines()
            if len(w := line.split()) >= 7 and w[0].isdigit()}


def section(obj, name):
    off, size = parts(obj)[name]
    return obj.read_bytes()[off:off+size]


def resolve(kind, name):
    if kind == 'R_X86_64_GOTPCREL':
        version = '2.10' if name == 'accept4' else '2.2.5'
        line, = [s for s in rel if 'R_X86_64_GLOB_DAT' in s and
                 s.endswith(f' {name}@GLIBC_{version} + 0')]
        print(line)
        return int(line.split()[0], 16)
    assert kind == 'R_X86_64_PLT32'
    if name == '_Unwind_Resume':
        line, = [s for s in rel if 'R_X86_64_JUMP_SLOT' in s and
                 s.endswith(' _Unwind_Resume@GCC_3.0 + 0')]
        print(line)
        stub = 0x63f0a50
        code = image[stub-4096:stub-4090]
        assert code[:2] == b'\xff\x25' and stub+6+struct.unpack('<i', code[2:])[0] == int(line.split()[0], 16)
        print(hex(stub), code.hex())
        return stub
    assert 'drop_in_place$LT$std..io..error..Error$GT$' in name
    # Previously mapped conditional placement. No identity claim for this helper.
    return 0x475b210


def check(obj, sec, va, count, resolver=resolve, lsda=None):
    p, start, target = frame(va)
    source = section(obj, sec)
    assert start == va and len(source) == len(target)
    print(sec, 'raw equal', sum(a == b for a, b in zip(source, target)), '/', len(target))
    print('object', source.hex() + '\ntarget', target.hex())
    block = run('objdump', '-r', obj).split('RELOCATION RECORDS FOR ['+sec+']:\n')[1].split('\n\n')[0]
    linked = bytearray(source)
    flips = [0, len(target)-1]
    for line in block.splitlines()[1:]:
        field, kind, expr = line.split()
        symbol, addend = expr.rsplit('-', 1)
        off = int(field, 16)
        assert int(addend, 16) == 4 and linked[off:off+4] == bytes(4)
        dest = resolver(kind, symbol)
        print(line.rstrip(), '=>', hex(dest))
        struct.pack_into('<i', linked, off, dest-4-va-off)
        flips.append(off)
    assert len(flips) == count+2 and linked == target
    for i in flips:
        bad = linked.copy()
        bad[i] ^= 1
        assert bad != target
    print('placed equal', len(target), sha256(linked).hexdigest(), 'rejected flips', flips)
    if lsda:
        assert image[p+16] == 4 and p+17+struct.unpack_from('<i', image, p+17)[0] == lsda
        table = section(obj, sec.replace('.text.', '.gcc_except_table.'))
        actual = image[lsda:lsda+len(table)]
        print('LSDA', hex(lsda), table.hex(), actual.hex())
        assert table == actual and table[:3] == bytes.fromhex('ffff01')
        assert table[4] ^ 1 != actual[4]
        return table


if __name__ == '__main__':
    caller(0x2afb455, 0x475b050)
    caller(0x2a6481a, 0x475b3f0, 0x64e70a8)
    caller(0x2b78605, 0x475b2e0, 0x64e7788)
    caller(0x5ab3f17, 0x475b2e0, 0x64e7788)
    _, _, helper = frame(0x475b210)
    assert len(helper) == 206
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        objects = list(build(Path(tmp)))
        sizes = {int(w[1], 16) for obj in objects for line in run('nm', '-S', obj).splitlines()
                 if len(w := line.split()) == 4 and 'drop_in_place$LT$std..io..error..Error$GT$' in w[3]}
        assert sizes == {172}
        print('drop helper mismatch', sizes, len(helper))
        for name, va, n in [('tcp6accept', 0x475b050, 3), ('TcpListener4bind', 0x475b3f0, 7),
                            ('TcpStream7connect', 0x475b2e0, 8)]:
            (obj, sec), = [(o, s) for o in objects for s in parts(o)
                           if s.startswith('.text.') and name+'17h' in s]
            table = check(obj, sec, va, n, lsda=0x34d634 if n == 8 else None)
            if table:
                assert table.hex() == 'ffff010bcc0105fc0100d1013e000000'
