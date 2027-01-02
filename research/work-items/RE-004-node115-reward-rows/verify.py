"""RE-004 #3913. Rebuild the mutable token iterator and check its only four operands."""
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare, digest, require
from elf_index import sections
from fde_extents import fde_extents

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x4506370, 0x45065c0
CALL = 0x3c180f3
SOURCE = 'src/node115-fees/src/reward_rows.rs'
NAV = b'/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/navigate.rs'
SLOT = 0x64df830
BINDINGS = [(0x235, 2, 0x648f338), (0x23b, 9, SLOT),
            (0x244, 2, 0x648f350), (0x24a, 9, SLOT)]
FLAGS = ['rustc', '+1.95.0', '--edition=2021', '--crate-type=lib', '--crate-name=fees_probe',
         '--emit=obj', '-Copt-level=3', '-Coverflow-checks=on', '-Ccodegen-units=16']


def build():
    with tempfile.TemporaryDirectory() as out:
        subprocess.run([*FLAGS, '--out-dir', out, SOURCE], cwd=ROOT, check=True)
        obj, = [file.read_bytes() for file in Path(out).glob('*.o')
                if b'RewardsMut$u20$as' in file.read_bytes()]
        return obj


def extract(obj, read, frame):
    require(struct.unpack_from('<HH', obj, 16) == (1, 62), 'expected x86-64 ET_REL')
    secs = sections(obj)
    data = {s['name']: obj[s['offset']:s['offset']+s['size']] for s in secs}
    names = data['.strtab']
    syms = []
    for n, info, _, idx, value, size in struct.iter_unpack('<IBBHQQ', data['.symtab']):
        name = names[n:names.index(0, n)].decode()
        syms.append((name or secs[idx]['name'], info & 15, idx, value, size))
    (name, _, idx, pos, size), = [s for s in syms if s[1] == 2 and 'RewardsMut' in s[0]
                                and '4next17h' in s[0]]
    section = '.text.' + name
    body = data[section]
    require(secs[idx]['name'] == section and pos == 0 and size == len(body) == END-START,
            'function extent')
    fields = []
    rows = struct.iter_unpack('<QQq', data['.rela'+section])
    for (off, info, add), (offset, kind, va) in zip(rows, BINDINGS, strict=True):
        require((off, info & 0xffffffff, add) == (offset, kind, -4)
                and body[off:off+4] == bytes(4), 'unexpected code relocation')
        sym, _, idx, pos, _ = syms[info >> 32]
        require(pos == 0, 'unexpected symbol value')
        if kind == 2:
            require(body[off-3:off] == b'\x48\x8d\x3d' and sym.startswith('.data.rel.ro.')
                    and data[sym] == read(va, 24), 'Location contents')
            pointer, ref, bias = struct.unpack('<QQq', data['.rela'+sym])
            _, _, index, value, _ = syms[ref >> 32]
            require((pointer, ref & 0xffffffff) == (0, 1)
                    and data[secs[index]['name']][value+bias:value+bias+len(NAV)] == NAV,
                    'object Location path')
        else:
            require(idx == 0 and sym.endswith('4core6option13unwrap_failed')
                    and body[off-2:off] == b'\xff\x15', 'panic call')
        fields.append(dict(offset=off, width=4, kind=kind, addend=add, symbol=sym,
                           target_va=hex(va)))

    # The ET_REL FDE ends in four additional DW_CFA_nop padding bytes.
    eh = data['.eh_frame']
    lsda = data['.gcc_except_table.'+name]
    refs = [(o, syms[i >> 32][0], i & 0xffffffff, a)
            for o, i, a in struct.iter_unpack('<QQq', data['.rela.eh_frame'])]
    require(refs[1:] == [(0x28, section, 2, 0), (0x31, '.gcc_except_table.'+name, 2, 0)],
            'unwind associations')
    target_fde = read(frame['fde'], 52)
    require(struct.unpack_from('<I', target_fde)[0] == 48
            and struct.unpack_from('<I', eh, 0x20)[0] == 52
            and struct.unpack_from('<IB', eh, 0x2c) == (size, 4)
            and eh[0x35:] == target_fde[21:] + bytes(4), 'CFA instructions')
    require(len(lsda) == 16 and lsda == read(frame['lsda'], 16), 'exception table')
    return name, body, fields, lsda


def validate(source, target, fields):
    require(len(source) == len(target) and all(off + 4 <= len(target) for off, _, _ in BINDINGS), 'truncated body')
    result = compare(source, target, fields)
    require(result['relocation_qualified'], 'instruction mismatch')
    for off, _, va in BINDINGS:
        require(START + off + 4 + struct.unpack_from('<i', target, off)[0] == va,
                'linked destination')
    return result


def main():
    version = subprocess.check_output(['rustc', '+1.95.0', '-Vv'], text=True)
    require('release: 1.95.0\n' in version and 'LLVM version: 22.1.2\n' in version,
            'compiler changed')
    image = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    require(digest(image) == SHA, 'expected node #115')
    secs = sections(image)

    def read(va, size):
        s, = [s for s in secs if s['flags'] & 2 and s['type'] != 8
              and s['address'] <= va and va + size <= s['address'] + s['size']]
        off = s['offset'] + va - s['address']
        return image[off:off+size]

    _, frames, _ = fde_extents(image)
    for start, end in [(0x3c17fc0, 0x3c18252), (0x1680c10, 0x1680c29), (START, END)]:
        frame, = [f for f in frames if f['start'] == start]
        require(frame['section'] == '.text' and frame['end'] == end, 'wrong FDE')
    require(read(CALL, 5) == b'\xe8' + struct.pack('<i', START-CALL-5), 'writer call')
    rela, = [s for s in secs if s['name'] == '.rela.dyn']
    rows = list(struct.iter_unpack('<QQq', read(rela['address'], rela['size'])))
    bindings = {SLOT: 0x1680c10, 0x648f338: 0x43a956, 0x648f350: 0x43a956}
    for slot, va in bindings.items():
        require([(k, v) for a, k, v in rows if a == slot] == [(8, va)], 'relative binding')
    require(read(0x43a956, len(NAV)) == NAV, 'target path')
    for addr, line, col in [(0x648f338, 560, 47), (0x648f350, 173, 36)]:
        require(struct.unpack('<QII', read(addr+8, 16)) == (len(NAV), line, col), 'Location')
    obj = build()
    require(obj == build(), 'object drift')
    symbol, source, fields, lsda = extract(obj, read, frame)
    target = read(START, END-START)
    result = validate(source, target, fields)
    for i in range(len(target)):
        changed = bytearray(target)
        changed[i] ^= 1
        try:
            validate(source, changed, fields)
        except ValueError:
            continue
        raise ValueError(f'undetected change at +{i:#x}')
    record = dict(target_sha256=SHA, start=START, end=END, fde=frame['fde'], caller=CALL,
                  target_hex=target.hex(), target_body_sha256=digest(target), source=SOURCE,
                  source_sha256=digest((ROOT / SOURCE).read_bytes()), symbol=symbol,
                  source_body_sha256=digest(source), relocations=fields, comparison=result,
                  relative={hex(k): hex(v) for k, v in bindings.items()},
                  lsda=frame['lsda'], lsda_hex=lsda.hex(), rejected_bit_flips=len(target))
    for file, text in [('rebuilt.hex', source.hex()+'\n'),
                       ('records.json', json.dumps(record, indent=2)+'\n')]:
        path = HERE / file
        if sys.argv[1:] == ['--write']:
            path.write_text(text)
        require(path.read_text() == text, file+' drift')
    print('RE-004 #115', SHA, hex(START), hex(END))
    print(result)
    print('Two identical objects, 16 exception bytes equal, 592 single-bit changes rejected')


if __name__ == '__main__':
    main()
