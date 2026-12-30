"""RE-002 i11389. Recompile standalone Rust probes and check target edges."""
import csv
import hashlib
import json
from pathlib import Path
import runpy
import sys
assert len(sys.argv) == 1
import struct
import subprocess
import tempfile

import capstone

HERE = Path(__file__).resolve().parent
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
extract = runpy.run_path('research/work-items/RE-001-node115-upper-l1map-drop-variants/build.py')['obj_functions']
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def sha(data):
    return hashlib.sha256(data).hexdigest()


def build(src, threshold, pattern):
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, 'rows.rs').write_text(src, encoding="utf-8")
        args = ['rustc', '+1.95.0', '--crate-type=lib', '--emit=obj', '-O', '-C', 'overflow-checks=yes',
                f'-Cllvm-args=-inline-threshold={threshold}', 'rows.rs']
        subprocess.run(args, cwd=tmp, check=True)
        obj = Path(tmp, 'rows.o')
        print(' '.join(args), sha(src.encode()), sha(obj.read_bytes()))
        return extract(obj, pattern)


def inputs():
    assert __debug__
    elf = Path('artifacts/node/115/hl-node').read_bytes()
    assert sha(elf) == SHA
    print('RE-002 #11389 node115', SHA, 'Capstone', capstone.__version__)
    print(subprocess.check_output(['rustc', '-Vv'], text=True))
    with open('work/index/node-115-fde.tsv') as f:
        frames = {int(x['start_va'], 16): x for x in csv.DictReader(f, delimiter='\t')}

    def body(va, size):
        row = frames[va]
        assert int(row['end_va'], 16) == va + size and row['section'] == '.text'
        b = elf[va-4096:va-4096+size]
        print(row, sha(b))
        return b
    return body


def compare(target, code, rel):
    assert len(target) == len(code)
    mask = {n for r in rel for n in range(r['offset'], r['offset']+r['width'])}
    diff = [n for n in range(len(code)) if target[n] != code[n]]
    fixed = sorted(set(diff)-mask)
    print('raw', len(code)-len(diff), '/', len(code), diff,
          'fixed', len(code)-len(mask)-len(fixed), '/', len(code)-len(mask), fixed)
    return fixed


def check(va, target, pair, edges):
    code, rel = pair
    print('object', sha(code), code.hex())
    assert not compare(target, code, rel)
    ins = list(md.disasm(target, va))
    assert sum(i.size for i in ins) == len(code)
    for i in ins:
        print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str or '-')
    assert len(rel) == len(edges)
    for field, (off, kind, name, dest) in zip(rel, edges):
        assert (field['offset'], field['kind'], field['width'], field['addend']) == (off, kind, 4, -4)
        assert name in field['symbol']
        i, = [x for x in ins if x.address+x.size == va+off+4]
        assert (kind == 4 and i.mnemonic == 'call' and i.imm_size == 4 or
                kind == 9 and 'rip' in i.op_str and i.disp_size == 4)
        assert va+off+4+struct.unpack_from('<i', target, off)[0] == dest
        print(field, hex(dest))
    def valid(data):
        test = bytearray(data)
        for off, _, _, dest in edges:
            if struct.unpack_from('<i', test, off)[0] != dest-(va+off+4):
                return False
            test[off:off+4] = bytes(4)
        return test == code
    assert valid(target)
    for j in range(len(target)):
        bad = bytearray(target)
        bad[j] ^= 1
        assert not valid(bad)
    print('rejected single-bit changes at all', len(target), 'positions')


if __name__ == '__main__':
    body = inputs()
    va = 0x2eee4a0
    t = body(va, 92)
    parent = body(0x2eeeee0, 286)
    for i in md.disasm(parent, 0x2eeeee0):
        if i.mnemonic in ('imul', 'call', 'jmp') or i.address == 0x2eeefe8:
            print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)
    assert parent[0x108:0x110].hex() == '4889e7e8b0f4ffff'
    assert sha(body(0x2ee8820, 934)) == '3625c4a52bad320629b85bdef2e6656cba42e03cb7d79a9eacc6a9008b6bb1a5'
    old = HERE.parents[1] / 'RE-002-i3929-harness-same-extent-census'
    r, = [x for x in json.loads((old/'census.json').read_bytes())['records'] if x['start'] == va]
    off = r['source_offset']
    neg = (old/'bodies.bin').read_bytes()[off:off+92]
    assert sha(neg) == r['source_body_sha256']
    print(r['source_symbol'], neg.hex())
    assert len(compare(t, neg, r['relocations'])) == 7
    src = (HERE/'rows.rs').read_text(encoding="utf-8")
    def probe(text):
        obj = build(text, 450, 'drop_in_place')
        (key, pair), = [(k,v) for k,v in obj.items() if 'alloc..vec..Vec' in k]
        print(key)
        print('slice size', len(obj[pair[1][0]['symbol'].removeprefix('.text.')][0]))
        return pair
    pair = probe(src)
    assert pair == probe(src)
    check(va, t, pair, [(20,4,'u5b$$LP$core..result',0x2ee8820),
                        (48,9,'_rjem_sdallocx',0x64df4a0),
                        (80,9,'_rjem_sdallocx',0x64df4a0),
                        (88,4,'_Unwind_Resume',0x63f0a50)])
    assert compare(t, *probe(src.replace('[u64; 7]', '[u64; 9]'))) == [35,72]
