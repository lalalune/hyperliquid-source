"""Static only. Compare LLD folding decisions against RocksDB range calls."""
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parent.parent
src = root / 'gcc13-string-guards/probe.cc'
image = Path('artifacts/node/115/hl-node').read_bytes()
digest = hashlib.sha256(image).hexdigest()
assert digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print(digest, 'probe', hashlib.sha256(src.read_bytes()).hexdigest())
records = json.loads((root / 'linked-comparison.json').read_text())['records']
by_va = {r['start']: r for r in records}
frames = {int(row.split()[0], 16): row.split() for row in
          Path('work/index/node-115-fde.tsv').read_text().splitlines()[1:]}


def body(va):
    r = by_va[va]
    f = frames[va]
    assert int(f[1], 16) == r['end'] and int(f[4], 16) == r['fde']
    data = image[va-4096:r['end']-4096]
    assert hashlib.sha256(data).hexdigest() == r['sha256']
    return data


def run(*args):
    return subprocess.check_output(args, text=True).strip()


lld = Path(run('rustc', '--print', 'sysroot')) / 'lib/rustlib/x86_64-unknown-linux-gnu/bin/gcc-ld/ld.lld'
for tool in ('g++', lld, 'nm', 'objcopy'):
    print(run(tool, '--version').splitlines()[0])
imports = ['memcpy=0x63f0a60', '__stack_chk_fail=0x63f0d70', '_ZdlPvm=0x63f0d80',
           '_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE9_M_createERmm=0x63f0e10']


def compare(tmp, base):
    pair = [base, base + 176]
    symbols = {va: by_va[va]['builds'][0]['symbol'] for va in pair}
    assert len(set(symbols.values())) == 2
    calls = []
    for dest, sym in symbols.items():
        print(hex(dest), frames[dest], sym, body(dest).hex())
        for va, r in by_va.items():
            for off, kind, section, endpoint, addend in r['builds'][0]['fields']:
                if endpoint != dest:
                    continue
                assert (kind, section, addend) == (2, '.text.' + sym, -4)
                ins = body(va)[off-1:off+4]
                assert ins[0] in (232, 233) and va+off+4+int.from_bytes(ins[1:], 'little', signed=True) == dest
                calls.append((va+off+4, ins[1:], dest))
                print(r['id'], hex(va+off-1), ins.hex(), hex(dest))
    assert set(d for _, _, d in calls) == set(pair)
    for mode in ('none', 'safe', 'all'):
        run(lld, '--icf='+mode, '-Ttext='+hex(base), '-e', '0',
            *['--defsym='+s for s in imports], tmp/'probe.o', '-o', tmp/'out')
        syms = {s: (int(v, 16), int(n, 16)) for v, n, t, s in
                (row.split() for row in run('nm', '-S', tmp/'out').splitlines()
                 if '_M_construct' in row)}
        run('objcopy', '-O', 'binary', '-j', '.text', tmp/'out', tmp/'text')
        data = (tmp/'text').read_bytes()
        placed = {}
        for va, sym in symbols.items():
            addr, size = syms[sym]
            placed[va] = addr
            code = data[addr-base:addr-base+size]
            print(mode, hex(addr), size, code.hex())
            assert code == body(addr)
        assert list(placed.values()) == ([base, base] if mode == 'all' else pair)
        hits = sum((placed[d]-end).to_bytes(4, 'little', signed=True) == raw for end, raw, d in calls)
        assert hits == sum(d == base or mode != 'all' for _, _, d in calls)
        assert all((d+1-end).to_bytes(4, 'little', signed=True) != raw for end, raw, d in calls)
        print(mode, 'placements', len(set(placed.values())), 'edges', hits, '/', len(calls))


with tempfile.TemporaryDirectory(dir='work') as folder:
    tmp = Path(folder)
    run('g++', '-std=c++17', '-O3', '-fPIC', '-ffunction-sections',
        '-fno-inline-functions', '-fno-inline-small-functions', '-c', src, '-o', tmp/'probe.o')
    print('object', run('sha256sum', tmp/'probe.o').split()[0])
    for start in (0x5ebadb0, 0x6182b10):
        compare(tmp, start)
