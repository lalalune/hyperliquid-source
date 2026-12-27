"""Compile and place the #115 peer work destructor without running either body."""
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

import capstone as cs

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_compare_115 as U
from unwind_compare_115 import require

START, SIZE = 0x5a49fd0, 654
CALLERS = {0x5a5c610: [0x17e], 0x5a82670: [0x51f7, 0x6bc8]}
DIRECT = {'transfer': 0x5a4a380, 'deliver': 0x5a3c400, 'iterator': 0x59d3250,
          'split': 0x5a3cfc0, '_Unwind_Resume': 0x63f0a50}
GOT = {'release_first': (0x64e4f98, 0x5a8d7c0), 'release_second': (0x64e4fa0, 0x5a8b3e0),
       'panic_in_cleanup': (0x64df4c0, 0x1680cab)}
FLAGS = ['rustc', '+1.95.0', '--edition=2021', '--crate-name=task', '--crate-type=bin',
         '-Copt-level=3', '-Coverflow-checks=yes', '-Ccodegen-units=1', '--emit=llvm-ir,obj']
LLC = ['llc', '-function-sections', '-O3', '-relocation-model=pic', '-filetype=obj']


def hint(ir):
    # Select the ordinary path at +16 (the unwind load has noalias metadata).
    anchor = ('  %_10 = getelementptr inbounds nuw i8, ptr %p, i64 16\n'
              '  %_8 = load ptr, ptr %_10, align 8, !noundef !4\n'
              '  %30 = icmp eq ptr %_8, null\n'
              '  br i1 %30, label %bb10, label %bb7')
    require(ir.count(anchor) == 1 and '!9999' not in ir, 'ordinary null test')
    return (ir.replace(anchor, anchor + ', !prof !9999')
            + '\n!9999 = !{!"branch_weights", i32 49, i32 51}\n')


def refs(image):
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    for start, offsets in CALLERS.items():
        size = image.fdes[start]['end'] - start
        ops = list(decoder.disasm(image.body(start, size), start))
        require(sum(x.size for x in ops) == size, 'incomplete caller')
        require([x.address - start for x in ops if x.mnemonic == 'call'
                 and x.op_str == hex(START)] == offsets, 'caller offsets')
    for slot, target in GOT.values():
        require(image.slots[slot] == hex(target) and target in image.fdes, 'GOT binding')
    for key, target in DIRECT.items():
        if key != '_Unwind_Resume':
            require(target in image.fdes, 'callee boundary')
    plt = DIRECT['_Unwind_Resume']
    at = image._offset('.plt', plt)
    require(image.data[at:at+2] == b'\xff\x25', 'PLT jump')
    cell = plt + 6 + struct.unpack_from('<i', image.data, at+2)[0]
    section = image.secs['.rela.plt']
    table = image.data[section['offset']:section['offset'] + section['size']]
    names = list(image._symtab('.dynsym', '.dynstr'))
    require([names[info >> 32][0] for address, info, addend in struct.iter_unpack('<QQq', table)
             if address == cell and info & 0xffffffff == 7 and not addend] == ['_Unwind_Resume'],
            'resume symbol')


def field_name(name):
    if name == '_RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup':
        return 'panic_in_cleanup'
    for key in ('transfer', 'deliver', 'iterator', 'split'):
        if re.fullmatch(r'\.text\._ZN4task' + str(len(key)) + key + r'17h[0-9a-f]{16}E', name):
            return key
    require(name in ('release_first', 'release_second', '_Unwind_Resume'), 'unexpected symbol')
    return name


def compare(obj, image, expected=True):
    (_, index, start, size), = [r for r in obj.functions() if 'cancel' in r[0]]
    body = obj.section(index)
    require(start == 0 and size == len(body) == SIZE, 'compiler extent')
    require(image.fdes[START]['end'] == START + SIZE, 'node extent')
    target = image.body(START, SIZE)
    frame = obj.frame(index, 0)
    unequal = U.differences(frame, image.frame(START))
    if expected:
        require(not unequal, 'unwind differences ' + str(unequal))
    placed, fields, used = bytearray(body), [], set()
    for offset, (kind, symbol, addend) in sorted(obj.relocations(index).items()):
        name, _, section, value = obj.syms[symbol][:4]
        key = field_name(obj.text(name) or obj.section_name(section))
        require(value == 0 and addend == -4 and body[offset:offset+4] == bytes(4), 'field')
        if key in DIRECT:
            require(kind == 4 and body[offset-1] == 0xe8, 'PLT32')
            destination = DIRECT[key]
        else:
            require(kind == (41 if expected else 9)
                    and body[offset-2:offset] in (b'\xff\x15', b'\xff\x25'), 'GOTPCREL')
            destination = GOT[key][0]
        struct.pack_into('<i', placed, offset, destination + addend - START - offset)
        fields.append(dict(offset=offset, kind=kind, addend=addend, name=key, address=hex(destination)))
        used.update(range(offset, offset+4))
    require(len(used) == 92 and len(fields) == 23, 'relocation count')
    fixed = [i for i in range(size) if i not in used and body[i] != target[i]]
    if expected:
        require(not fixed, 'fixed byte mismatch')
        require(placed == target, 'placed mismatch')
    doc = dict(body=body.hex(), fields=fields, fixed_differences=fixed,
               raw_differences=[i for i in range(size) if body[i] != target[i]],
               unwind={k: frame[k] for k in U.FIELDS}, sites=frame['sites'], unequal=unequal)
    return doc, bytes(placed)


def build(folder, image):
    refs(image)
    subprocess.run([*FLAGS, str(HERE / 'task.rs')], cwd=folder, check=True)
    (folder / 'weighted.ll').write_text(hint((folder / 'task.ll').read_text()))
    subprocess.run([*LLC, 'weighted.ll', '-o', 'weighted.o'], cwd=folder, check=True)
    baseline, _ = compare(U.Object((folder / 'task.o').read_bytes()), image, False)
    current, placed = compare(U.Object((folder / 'weighted.o').read_bytes()), image)
    doc = dict(sha256=U.SHA256, start=hex(START), size=SIZE, callers=CALLERS,
               baseline=baseline, weighted=current, placed_sha256=sha256(placed).hexdigest())
    print('node115', U.SHA256, hex(START), SIZE, 'bytes')
    print('callers', {hex(k): list(map(hex, v)) for k, v in CALLERS.items()})
    for name in ('baseline', 'weighted'):
        item = doc[name]
        print(name, 'raw unequal', len(item['raw_differences']), 'fixed unequal',
              len(item['fixed_differences']), 'unwind differences', item['unequal'])
    print('placed', len(current['fields']), 'fields, 0 differences, SHA-256', doc['placed_sha256'])
    return {'records.json': (json.dumps(doc, indent=1, default=bytes.hex) + '\n').encode(),
            'placed.bin': placed}


if __name__ == '__main__':
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as tmp:
        for name, data in build(Path(tmp), U.load_target()).items():
            require(data == (HERE / name).read_bytes(), 'drift ' + name)
