"""Compare unmodified ThinLTO symbols before the final link."""
from hashlib import sha256
from pathlib import Path
import json
import struct
import subprocess
import sys
import tempfile

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent / 'duration-collector'))
from compare import TARGET, lines, decode, show, validate, verify_calls

assert __debug__


def compile_rows(src, units, token):
    driver = here / 'driver.rs'
    common = ['rustc', '--edition=2021', '-O']
    lib = common + ['--crate-type=rlib', '--crate-name=rows', '-Coverflow-checks=yes',
                    f'-Ccodegen-units={units}']
    link = common + ['--crate-type=cdylib', '--extern', 'rows=librows.rlib',
                     '-Clto=thin', '-Ccodegen-units=16', '-Csave-temps']
    with tempfile.TemporaryDirectory(dir='work') as folder:
        for args, path in [(lib, src), (link, driver)]:
            print(*args, path.name, sha256(path.read_bytes()).hexdigest())
            subprocess.run([*args, path.resolve()], cwd=folder, check=True)
        objects = list(Path(folder).glob('driver.rows.*.o'))
        (obj, row), = [(o, line.split()) for o in objects for line in lines('nm', '-S', o)
                       if ' T ' in line and token in line]
        symbol = row[-1]
        section = '.text.' + symbol
        hdr, = [l.split() for l in lines('objdump', '-h', obj) if l.split()[1:2] == [section]]
        size, offset = int(hdr[2], 16), int(hdr[5], 16)
        assert int(row[0], 16) == 0 and int(row[1], 16) == size
        refs = [l.split() for l in lines('objdump', '-r', '-j', section, obj)
                if 'R_X86_64_' in l]
        return symbol, obj.read_bytes()[offset:offset+size], refs


def prove(src, units, token, start, bindings):
    for tool in ('rustc', 'objdump', 'readelf'):
        print(lines(tool, '--version')[0])
    record = compile_rows(src, units, token)
    assert record == compile_rows(src, units, token)
    symbol, raw, refs = record
    print(symbol, len(raw), sha256(raw).hexdigest(), raw.hex())
    ins = decode(start)
    show(ins)
    target = b''.join(i.bytes for i in ins)
    print('target', target.hex())
    assert len(raw) == len(target) and len(refs) == len(bindings)
    placed = bytearray(raw)
    for (offset, kind, expr), (name, dest) in zip(refs, bindings):
        p = int(offset, 16)
        got = dest >= 0x64df000
        assert kind == ('R_X86_64_GOTPCREL' if got else 'R_X86_64_PLT32')
        assert raw[p-(2 if got else 1):p] == (b'\xff\x15' if got else b'\xe8')
        assert name in expr and expr.endswith('-0x0000000000000004')
        assert placed[p:p+4] == bytes(4)
        print(offset, kind, expr, hex(dest))
        struct.pack_into('<i', placed, p, dest - 4 - start - p)
    print('placed', placed.hex())
    assert placed == target and raw != target and placed[:-1] != target
    for offset, _, _ in refs:
        bad = placed.copy()
        p = int(offset, 16)
        struct.pack_into('<i', bad, p, struct.unpack_from('<i', bad, p)[0]+8)
        assert bad != target
    for i in range(len(raw)):
        bad = placed.copy()
        bad[i] ^= 1
        assert bad != target
    print(json.dumps(dict(start=hex(start), bytes=len(raw), builds=2, relocations=len(refs),
                          raw_diff=sum(a != b for a, b in zip(raw, target)), placed_diff=0,
                          wrong_destinations=len(refs), flips=len(raw), truncations=1)))


if __name__ == '__main__':
    drift = 0x3deffc0
    caller = decode(0x36f0d60)
    validate(caller, drift, [0x9d])
    show([i for i in caller if i.address == 0x36f0dfd])
    verify_calls({0x64e9818: 0x42be030})
    entry, = [l for l in lines('readelf', '-Wr', TARGET) if l.startswith('00000000064df508')]
    assert 'GLOB_DAT' in entry and 'memcpy@GLIBC_2.14' in entry
    print(entry)
    quick = ('9quicksort17', 0x64e9818)
    copy = ('memcpy-', 0x64df508)
    prove(here.parent / 'duration-promotion-sort/promote.rs', 2, '5drift4sort17', drift,
          [quick, copy, quick, quick, copy, quick])
