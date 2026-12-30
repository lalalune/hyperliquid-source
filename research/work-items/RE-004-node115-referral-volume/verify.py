"""Reproduce the two-representation referral selector. Keep the earlier short candidate as a negative control."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare, require
from elf_index import sections
from fde_extents import fde_extents

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x3c17390, 0x3c17590
CALLERS = [0x3c15db3, 0x3c16224, 0x3c168af, 0x3c169af, 0x3c16ebc]
FLAGS = ['rustc', '+1.95.0', '--edition=2021', '-Copt-level=3', '-Coverflow-checks=on',
         '--crate-type=lib', '--crate-name=fees_probe', '--emit=obj', '-Ccodegen-units=16',
         '-Cllvm-args=-import-instr-limit=40']


def _strict_object_pairs_216_2234(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def sha(data):
    return hashlib.sha256(data).hexdigest()


def build():
    with tempfile.TemporaryDirectory() as out:
        subprocess.run([*FLAGS, '--out-dir', out, 'probe.rs'], check=True, cwd=HERE)
        obj, = [f.read_bytes() for f in Path(out).glob('*.o') if b'15active_discount17h' in f.read_bytes()]
    secs = sections(obj)
    data = {s['name']: obj[s['offset']:s['offset']+s['size']] for s in secs}
    names = data['.strtab']
    syms = []
    for n, info, _, idx, value, length in struct.iter_unpack('<IBBHQQ', data['.symtab']):
        name = names[n:names.index(0, n)].decode()
        if info & 15 == 3:
            name = secs[idx]['name']
        syms.append((name, info & 15, idx, value, length))
    (name, _, idx, pos, size), = [s for s in syms if s[1] == 2 and '15active_discount17h' in s[0]]
    section = '.text.' + name
    body = data[section]
    require(secs[idx]['name'] == section and pos == 0 and size == len(body), 'function extent')
    fields = []
    for off, info, addend in struct.iter_unpack('<QQq', data['.rela' + section]):
        sym = syms[info >> 32][0]
        require(addend == -4 and body[off:off+4] == bytes(4), 'RELA encoding')
        fields.append((off, info & 0xffffffff, sym, addend))
    return body, fields, name, sha(obj)


def check_loop(target, source):
    # Diagnostic only, after the distinct alignment gaps. Compare each linked
    # displacement to its destination separately from the zero RELA operands.
    require(len(target) == 512 and len(source) == 496, 'unexpected extents')
    require(target[0x79:0x11e] == source[0x75:0x11a], 'deque initialization')
    cursor = 0x130
    for pos, va in [(0x184, 0x37c6220), (0x1ba, 0x646e990), (0x1c0, 0x64e4ea8)]:
        require(target[cursor:pos] == source[cursor-16:pos-16], 'loop instructions')
        require(START + pos + 4 + struct.unpack_from('<i', target, pos)[0] == va,
                'loop operand')
        cursor = pos + 4
    require(target[cursor:] == source[cursor-16:], 'saturation and cutoff')


def main():
    version = subprocess.check_output(['rustc', '+1.95.0', '-Vv'], text=True)
    require('release: 1.95.0' in version and 'LLVM version: 22.1.2' in version, 'compiler')
    image = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    require(sha(image) == SHA, 'expected #115')
    secs = sections(image)

    def read(va, length):
        s, = [s for s in secs if s['flags'] & 2 and s['type'] != 8
              and s['address'] <= va and va + length <= s['address'] + s['size']]
        off = s['offset'] + va - s['address']
        return image[off:off+length]

    def destination(site, opcode):
        raw = read(site, len(opcode)+4)
        require(raw.startswith(opcode), 'wrong instruction')
        return site + len(raw) + struct.unpack('<i', raw[-4:])[0]

    _, frames, _ = fde_extents(image)
    frame, = [f for f in frames if f['start'] == START]
    require(frame['end'] == END and frame['section'] == '.text', 'selector extent')
    rela, = [s for s in secs if s['name'] == '.rela.dyn']
    rows = list(struct.iter_unpack('<QQq', read(rela['address'], rela['size'])))
    for slot, expected in [(0x64e6da8, START), (0x646e990, 0x43df4b), (0x64e4ea8, 0x4524e40)]:
        require([(k, v) for a, k, v in rows if a == slot] == [(8, expected)], 'relative binding')
    require(read(0x43df4b, 23) == b'l1/src/qtys/impl_ntl.rs' and
            struct.unpack('<QII', read(0x646e998, 16)) == (23, 682, 1), 'diagnostic Location')
    for caller in CALLERS:
        require(destination(caller, b'\xff\x15') == 0x64e6da8, 'calculator xref')
    target = read(START, END - START)
    old = json.loads((HERE / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_216_2234)
    short = bytes.fromhex(old['source_hex'])
    require(old['target_sha256'] == SHA and old['target_hex'] == target.hex()
            and sha(short) == old['source_body_sha256'] and not old['extent_match'],
            'historical comparison')
    check_loop(target, short)
    source, fields, symbol, obj_hash = build()
    require((source, fields, symbol, obj_hash) == build(), 'build drift')
    require(len(source) == len(target) == 512, "unexpected extent")
    bindings = [(0x19, 4, 'lookup17', 0x18, b'\xe8', 0x4716f00),
                (0x184, 4, 'tree_next17h', 0x183, b'\xe8', 0x37c6220),
                (0x1ba, 2, '.data.rel.ro.', 0x1b7, b'\x48\x8d\x35', 0x646e990),
                (0x1c0, 9, 'report_overflow17', 0x1be, b'\xff\x15', 0x64e4ea8)]
    rels = []
    for (off, kind, sym, add), (pos, k, label, site, opcode, va) in zip(fields, bindings, strict=True):
        require((off, kind) == (pos, k) and label in sym, 'object operand')
        require(source[site:off] == opcode and destination(START + site, opcode) == va,
                'operand instruction')
        rels.append(dict(offset=off, width=4, kind=kind, symbol=sym, addend=add, target_va=hex(va)))

    def validate(blob):
        result = compare(source, blob, rels)
        require(result['relocation_qualified'], 'non-relocation difference')
        for off, _, _, _, _, va in bindings:
            require(START + off + 4 + struct.unpack_from('<i', blob, off)[0] == va,
                    'linked operand')
        return result
    print('RE-004 #115', SHA, 'target', len(target), 'Rust', len(source))
    result = validate(target)
    for i in range(len(target)):
        changed = bytearray(target)
        changed[i] ^= 1
        try:
            validate(changed)
        except ValueError:
            continue
        raise ValueError(f'undetected change at +{i:#x}')
    record = dict(target_sha256=SHA, start=START, end=END, fde=frame['fde'], callers=CALLERS,
                  source_sha256=sha((ROOT / 'src/node115-fees/src/referral_volume.rs').read_bytes()),
                  target_body_sha256=sha(target), source_body_sha256=sha(source),
                  target_hex=target.hex(), symbol=symbol, relocations=rels, comparison=result,
                  rejected_bit_flips=len(target))
    for filename, text in [('matched.json', json.dumps(record, indent=2)+'\n'),
                           ('rebuilt.hex', source.hex()+'\n')]:
        path = HERE / filename
        if sys.argv[1:] == ['--write']:
            path.write_text(text)
        require(path.read_text() == text, filename + ' drift')
    print(result)
    print('Five calculator calls checked. Two identical objects, 512 mutations rejected.')


if __name__ == '__main__':
    main()
