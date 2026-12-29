"""Offline GCC exception comparison for the two db_options callback copies."""
from pathlib import Path
from hashlib import sha256
import json
import struct
import subprocess
import tempfile

here = Path(__file__).resolve().parent
target = Path('artifacts/node/115/hl-node')
node = target.read_bytes()
digest = sha256(node).hexdigest()
assert digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
if not __debug__:
    raise RuntimeError("assertions required")
print(digest, 'source', sha256((here/'probe.cc').read_bytes()).hexdigest())
rows = json.loads((here.parent/'linked-comparison.json').read_text(encoding="utf-8"))['records']
records = {r['start']: r for r in rows}
frames = {int(l.split()[0], 16): l.split() for l in
          Path('work/index/node-115-fde.tsv').read_text(encoding="utf-8").splitlines()[1:]}


def run(*args):
    return subprocess.check_output(args, text=True).strip()


def check(label, va, built, delta, flips):
    actual = node[va-delta:va-delta+len(built)]
    print(label, hex(va), len(built), built.hex(), actual.hex(), 'flip', *flips)
    assert built == actual
    for i in flips:
        bad = bytearray(built)
        bad[i] ^= 1
        assert bad != actual


def relocations(obj, section):
    lines = run('readelf', '-Wr', obj).split("Relocation section '.rela"+section+"'")[1]
    return [(int(x[0], 16), x[2], x[4], int(x[5]+x[6], 16))
            for line in lines.split('Relocation section')[0].splitlines()
            if 'R_X86_64_' in line for x in [line.split()]]


def extract(obj, name):
    out = obj.with_suffix('.raw')
    run('objcopy', '-O', 'binary', '-j', name, obj, out)
    return bytearray(out.read_bytes())


def word(buf, off, n):
    struct.pack_into('<i', buf, off, n)


def compile_probe(tmp, flag):
    obj = tmp/'probe.o'
    run('g++', '-std=c++17', '-O3', '-fPIC', '-ffunction-sections',
        *flag.split(), '-c', here/'probe.cc', '-o', obj)
    print(flag or 'default', sha256(obj.read_bytes()).hexdigest())
    return obj


def main(tmp):
    for tool in ('g++', 'readelf', 'objcopy'):
        print(run(tool, '--version').splitlines()[0])
    dynamic = run('readelf', '-Wr', target)
    for address, kind, name in [(0x64fee68, '64', '__gxx_personality_v0@CXXABI_1.3'),
                                (0x64ee178, 'JUMP_SLOT', '_Unwind_Resume@GCC_3.0')]:
        line, = [l for l in dynamic.splitlines() if name in l]
        print(line)
        assert int(line.split()[0], 16) == address and line.split()[2] == 'R_X86_64_'+kind
        assert line.split()[-2:] == ['+', '0']
    resume = 0x63f0a50
    check('PLT', resume, b'\xff\x25'+struct.pack('<i', 0x64ee178-resume-6), 4096, [2])
    starts = [0x60a63d0, 0x60a6450]
    syms = [records[v]['builds'][0]['symbol'] for v in starts]
    for flag, size in [('-fno-exceptions', 81), ('-fcf-protection=none', 106),
                       ('-fno-rtti', 118), ('-fno-asynchronous-unwind-tables', 118), ('', 118)]:
        obj = compile_probe(tmp, flag)
        for sym in syms:
            body = extract(obj, '.text.'+sym)
            print('object', len(body), body.hex())
            assert len(body) == size
        if flag == '-fno-exceptions':
            assert '.gcc_except_table' not in run('readelf', '-SW', obj)
            assert '_Unwind_Resume' not in run('readelf', '-Wr', obj)
        if size == 118:
            versions.add(obj.read_bytes())
    assert len(versions) == 1
    eh = extract(obj, '.eh_frame')
    cie = 0x13d7108
    assert relocations(obj, '.data.rel.local.DW.ref.__gxx_personality_v0') == [
        (0, 'R_X86_64_64', '__gxx_personality_v0', 0)]
    expected = [(19, 'R_X86_64_PC32', 'DW.ref.__gxx_personality_v0', 0)]
    word(eh, 19, 0x64fee68-cie-19)
    check('CIE', cie, eh[:32], 0, [19])
    for i, va in enumerate(starts):
        r = records[va]
        sym = syms[i]
        print(sym)
        _, end, size, _, f, c, lsda, index = frames[va]
        f, lsda = int(f, 16), int(lsda, 16)
        assert int(c, 16) == cie and int(end, 16) == r['end'] == va+int(size) == va+118
        assert f == r['fde']
        pc = 32+i*56
        for off, section in [(8, '.text.'), (17, '.gcc_except_table.')]:
            expected.append((pc+off, 'R_X86_64_PC32', section+sym, 0))
        frame = eh[pc:pc+56]
        assert struct.unpack_from('<III', frame) == (52, pc+4, 0)
        word(frame, 4, f+4-cie)
        word(frame, 8, va-f-8)
        word(frame, 17, lsda-f-17)
        check('FDE', f, frame, 0, [4, 8, 12, 17, 22])
        table = extract(obj, '.gcc_except_table.'+sym)
        assert table.hex() == 'ffff01083502510071050000'
        check('LSDA', lsda, table, 0, [4, 5, 6, 9])
        code = extract(obj, '.text.'+sym)
        assert sha256(code).hexdigest() == r['unlinked_sha256']
        assert relocations(obj, '.text.'+sym) == [(114, 'R_X86_64_PLT32', '_Unwind_Resume', -4)]
        word(code, 114, resume-va-118)
        check('text', va, code, 4096, [53, 81, 108, 114])
        assert sha256(code).hexdigest() == r['sha256']
        caller = 0x60aa2b0
        field, = [x for x in records[caller]['builds'][0]['fields'] if x[3] == va]
        print('xref', field)
        site = caller+field[0]-1
        check('call', site, b'\xe8'+struct.pack('<i', va-site-5), 4096, [1])
    assert relocations(obj, '.eh_frame') == expected
    print('text=236 FDE=112 LSDA=24 shared_CIE=32 calls=2')


if __name__ == '__main__':
    versions = set()
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        main(Path(tmp))
