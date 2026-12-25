"""Compare GCC range helper unwind output at known #115 placements."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile

root = Path(__file__).resolve().parent.parent
src = root / 'gcc13-string-guards/probe.cc'
image = Path('artifacts/node/115/hl-node').read_bytes()
digest = hashlib.sha256(image).hexdigest()
assert digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print(digest, 'probe', hashlib.sha256(src.read_bytes()).hexdigest())
records = json.loads((root / 'linked-comparison.json').read_text())['records']
frames = {int(row.split()[0], 16): row.split() for row in
          Path('work/index/node-115-fde.tsv').read_text().splitlines()[1:]}
cie, hdr = 0xca6ed8, 0xb9ea40
assert image[hdr:hdr+4].hex() == '011b033b'
assert struct.unpack_from('<i', image, hdr+4)[0]+hdr+4 == cie


def run(*args):
    return subprocess.check_output(args, text=True).strip()


def compare(tmp, flags):
    obj, raw = tmp/'probe.o', tmp/'frame'
    run('g++', '-std=c++17', '-O3', '-fPIC', '-ffunction-sections',
        '-fno-inline-functions', '-fno-inline-small-functions', *flags.split(),
        '-c', src, '-o', obj)
    print(flags or 'default', run('sha256sum', obj).split()[0])
    syms = {s: int(n, 16) for v, n, t, s in
            (line.split() for line in run('nm', '-S', obj).splitlines() if len(line.split()) == 4)}
    for sym in sorted(s for s in syms if '12_M_construct' in s or 'vector' in s and 'D2Ev' in s):
        run('objcopy', '-O', 'binary', '-j', '.text.'+sym, obj, raw)
        code = raw.read_bytes()
        assert len(code) == syms[sym] and code
        assert text.setdefault(sym, code) == code
        print('text', sym, len(code), hashlib.sha256(code).hexdigest())
    assert len(text) == 3 and text.keys() <= syms.keys()
    rel = run('readelf', '-Wr', obj)
    sections = run('readelf', '-SW', obj)
    if '.eh_frame ' not in sections:
        assert '.rela.eh_frame' not in rel and flags.endswith('-fno-exceptions')
        print('absent .eh_frame')
        return 0
    run('objcopy', '-O', 'binary', '-j', '.eh_frame', obj, raw)
    data = raw.read_bytes()
    assert data[:24] == image[cie:cie+24]
    print('CIE', hex(cie), data[:24].hex())
    rows = rel.split("Relocation section '.rela.eh_frame'")[1].split('Relocation section')[0]
    offsets = {}
    for line in rows.splitlines():
        if 'R_X86_64_' in line:
            off, info, kind, value, section, plus, addend = line.split()
            assert (kind, int(value, 16), plus, addend) == ('R_X86_64_PC32', 0, '+', '0')
            offsets[section] = int(off, 16)-8
    count = total = 0
    for r in records:
        va = r['start']
        sym = r['builds'][0]['symbol']
        if '12_M_construct' not in sym and va != 0x5d35c30:
            continue
        f = frames[va]
        dest = int(f[4], 16)
        assert dest == r['fde'] and int(f[5], 16) == cie
        assert hashlib.sha256(image[va-4096:r['end']-4096]).hexdigest() == r['sha256']
        pos = offsets['.text.'+sym]
        length, back, pc, size = struct.unpack_from('<4I', data, pos)
        assert back == pos+4 and pc == 0
        assert size == syms[sym] == r['end']-va == int(f[2])
        record = bytearray(data[pos:pos+length+4])
        if not flags:
            print(r['id'], hex(va), hex(dest), 'input', record.hex())
        struct.pack_into('<Ii', record, 4, dest+4-cie, va-dest-8)
        target = image[dest:dest+len(record)]
        if not flags:
            print('linked', record.hex(), 'target', target.hex())
        assert record == target
        for offset in (4, 8, 12, 18):
            bad = record.copy()
            bad[offset] ^= 1
            assert bad != target
        slot = hdr+12+int(f[-1])*8
        entry = struct.pack('<ii', va-hdr, dest-hdr)
        assert image[slot:slot+8] == entry
        if not flags:
            print('index', hex(slot), entry.hex())
        count += 1
        total += len(record)
    print('FDEs', count, 'bytes', total, 'index bytes', count*8)
    assert count == 33 and total == 1720
    return count


text = {}
for tool in ('g++', 'nm', 'objcopy', 'readelf'):
    print(run(tool, '--version').splitlines()[0])
with tempfile.TemporaryDirectory(dir='work') as folder:
    for opts in ('', '-fno-exceptions', '-fno-asynchronous-unwind-tables',
                 '-fno-asynchronous-unwind-tables -fno-exceptions -funwind-tables',
                 '-fno-asynchronous-unwind-tables -fno-exceptions'):
        count = compare(Path(folder), opts)
        assert count == (0 if opts.endswith('tables -fno-exceptions') else 33)
