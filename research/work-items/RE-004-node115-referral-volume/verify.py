"""Reproduce the two-representation referral selector. Deliberately unmatched."""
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
from byte_progress import require
from elf_index import sections
from fde_extents import fde_extents

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x3c17390, 0x3c17590
CALLERS = [0x3c15db3, 0x3c16224, 0x3c168af, 0x3c169af, 0x3c16ebc]
FLAGS = ['rustc', '+1.95.0', '--edition=2021', '-Copt-level=3', '-Coverflow-checks=on',
         '--crate-type=lib', '--crate-name=fees_probe', '--emit=obj', '-Ccodegen-units=16',
         '-Cllvm-args=-import-instr-limit=40']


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
    return body, fields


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
    source, fields = build()
    require((source, fields) == build(), 'build drift')
    # Identify corresponding operands for diagnosis only. No bytes are masked.
    bindings = [(0x19, 4, 'lookup17', 0x18, b'\xe8', 0x4716f00),
                (0x174, 4, 'btree..map..Iter', 0x183, b'\xe8', 0x37c6220),
                (0x1aa, 2, '.data.rel.ro.', 0x1b7, b'\x48\x8d\x35', 0x646e990),
                (0x1b0, 9, 'report_overflow17', 0x1be, b'\xff\x15', 0x64e4ea8)]
    for (off, kind, sym, _), (pos, k, label, site, opcode, va) in zip(fields, bindings, strict=True):
        require((off, kind) == (pos, k) and label in sym, 'object operand')
        require(destination(START + site, opcode) == va, 'target operand')
    print('RE-004 #115', SHA, 'target', len(target), 'Rust', len(source))
    require(len(source) == 496 and len(target) == 512, 'reassess extent mismatch')
    check_loop(target, source)
    for i in range(0x130, 0x200):
        changed = bytearray(target)
        changed[i] ^= 1
        try:
            check_loop(changed, source)
        except ValueError:
            continue
        raise ValueError(f'undetected change at +{i:#x}')
    print('Rejected 208 individual byte changes from loop entry to return')
    record = dict(target_sha256=SHA, start=START, end=END, fde=frame['fde'], callers=CALLERS,
                  source_sha256=sha((ROOT / 'src/node115-fees/src/referral_volume.rs').read_bytes()),
                  target_body_sha256=sha(target), source_body_sha256=sha(source),
                  target_hex=target.hex(), source_hex=source.hex(), object_relocations=fields,
                  raw_difference_offsets=[i for i in range(len(target))
                                          if target[i:i+1] != source[i:i+1]],
                  extent_match=False, relocation_qualified=False)
    text = json.dumps(record, indent=2) + '\n'
    path = HERE / 'records.json'
    if sys.argv[1:] == ['--write']:
        path.write_text(text)
    require(path.read_text() == text, 'comparison drift')
    print('Five calculator calls checked. Extent mismatch, no registry credit.')


if __name__ == '__main__':
    main()
