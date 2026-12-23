"""RE-011 #3917. Hold out the epoch wrapper and its unwind record."""
import hashlib
import io
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
from unittest.mock import patch

import capstone
from elftools.elf.elffile import ELFFile
from elftools.common.utils import struct_parse
from elftools.dwarf.structs import DWARFStructs

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-010-i3917-bridge-linked-decisions'))
import linked

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
DIS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
DIS.detail = True


def check(ok, label):
    if not ok:
        raise ValueError(label)


def build(path):
    # Keep the established source composition and compiler flags. Retain ET_REL.
    run = subprocess.run

    def limited(args, **kw):
        if args[0] == 'cargo':
            check('-j4' in args and '--offline' in args and '--locked' in args, 'recipe')
            args = ['-j2' if arg == '-j4' else arg for arg in args] + ['-Csave-temps']
        return run(args, **kw)

    with patch.object(subprocess, 'run', limited):
        linked.build(path)
    return [ELFFile(io.BytesIO(p.read_bytes())) for p in
            (path / 'target/release/deps').glob('node115_error_drop-*.rcgu.o')]


def relocations(obj, section):
    table = obj.get_section_by_name('.rela' + section)
    symbols = obj.get_section(table['sh_link'])
    for r in table.iter_relocations():
        sym = symbols.get_symbol(r['r_info_sym'])
        name = sym.name or obj.get_section(sym['st_shndx']).name
        yield r['r_offset'], r['r_info_type'], name, r['r_addend']


def model(objects, name):
    key = '.text.' + name
    obj, = [o for o in objects if o.get_section_by_name(key)]
    raw = obj.get_section_by_name(key).data()
    fields = sorted(relocations(obj, key))
    print(name, len(raw), raw.hex())
    for off, kind, sym, add in fields:
        check(kind in (2, 4, 9) and raw[off:off+4] == bytes(4), 'RELA')
        print(f' +{off:x} type={kind} {sym} {add:+d}')
    return obj, raw, fields


def word(data, off):
    return struct.unpack_from('<i', data, off)[0]


class Node:
    def __init__(self):
        raw = Path('artifacts/node/115/hl-node').read_bytes()
        check(hashlib.sha256(raw).hexdigest() == SHA, 'digest')
        self.elf = ELFFile(io.BytesIO(raw))
        hdr = self.elf.get_section_by_name('.eh_frame_hdr')
        base, data = hdr['sh_addr'], hdr.data()
        check(data[:4].hex() == '011b033b', 'header')
        self.index = {base+a: base+b for a, b in struct.iter_unpack(
            '<ii', data[12:12+8*word(data, 8)])}
        check(len(self.index) == word(data, 8), 'index')
        self.sections = {}
        for key in ('.text', '.eh_frame', '.gcc_except_table', '.plt'):
            s = self.elf.get_section_by_name(key)
            self.sections[key] = s['sh_addr'], s.data()

    def read(self, key, va, n):
        base, data = self.sections[key]
        off = va - base
        check(0 <= off <= len(data)-n, key)
        return data[off:off+n]

    def frame(self, va):
        f = self.index[va]
        head = self.read('.eh_frame', f, 16)
        cie = f+4-word(head, 4)
        common = self.read('.eh_frame', cie, 25)
        check(common[4:9] == bytes(4)+b'\1' and
              (common[9:17].hex() == '7a5200017810011b' or
               (common[9:13] == b'zPLR' and common[23:25] == b'\x1b\x1b')), 'CIE')
        check(f+8+word(head, 8) == va and word(head, 0) >= 12, 'start')
        return f, cie, word(head, 12)

    def body(self, va, size):
        f, _, n = self.frame(va)
        check(n == size, 'extent')
        data = self.read('.text', va, n)
        print(f'FDE {f:#x} {va:#x}+{n}', hashlib.sha256(data).hexdigest())
        return data

    def incoming(self, start, size, site):
        code = self.body(start, size)
        ins, = [i for i in DIS.disasm(code, start) if i.address == site]
        check(ins.bytes[0] == 0xe8, 'state call')
        print(f'{site:#x}', ins.bytes.hex(), ins.op_str)
        return ins.operands[0].imm


def compare(raw, target, fields):
    check(len(raw) == len(target), 'length')
    masked = {i for off, _, _, _ in fields for i in range(off, off+4)}
    diff = [i for i, (x, y) in enumerate(zip(raw, target)) if x != y]
    check(len(masked) == 4*len(fields) and masked.issuperset(diff), 'outside RELA')
    print('raw equal', len(raw)-len(diff), 'outside', len(raw)-len(masked),
          'differences', ','.join(map(str, diff)))


def calls(raw, fields):
    ins = [i for i in DIS.disasm(raw, 0) if i.mnemonic == 'call']
    check(len(ins) == len(fields), 'call count')
    for i, (off, kind, _, add) in zip(ins, fields):
        check(add == -4 and i.address+i.size == off+4 and
              ((kind == 4 and i.bytes[0] == 0xe8) or
               (kind == 9 and i.bytes[:2] == b'\xff\x15')), 'call field')


def predict(raw, target, va, fields, addresses):
    compare(raw, target, fields)
    for off, _, sym, add in fields:
        expected = addresses[sym] + add - (va + off)
        check(word(target, off) == expected, f'field {off:#x}')
        print(f' +{off:x} S/slot={addresses[sym]:#x} P={va+off:#x}',
              struct.pack('<i', expected).hex())


def reject(label, fn, reason):
    try:
        fn()
    except ValueError as error:
        check(str(error) == reason, 'wrong rejection')
        print('rejected', label, reason)
    else:
        raise ValueError('accepted ' + label)


def flip(data, offset):
    return data[:offset] + bytes([data[offset] ^ 1]) + data[offset+1:]


def cfg(code, table):
    # Decode LSDA call-site ranges and include landing pads as additional roots.
    check(table[:2] == b'\xff\x9b' and table[3] == 1, 'LSDA encoding')
    stream = io.BytesIO(table[5:5+table[4]])
    uleb = DWARFStructs(little_endian=True, dwarf_format=32, address_size=8).the_Dwarf_uleb128
    todo = [0]
    while stream.tell() < table[4]:
        start, size, pad, action = [struct_parse(uleb, stream) for _ in range(4)]
        print('LSDA', start, size, pad, action)
        check(start+size <= len(code), 'LSDA range')
        if pad:
            todo.append(pad)
    ins = {i.address: i for i in DIS.disasm(code, 0)}
    check(sum(i.size for i in ins.values()) == len(code), 'decode')
    seen = set()
    while todo:
        pc = todo.pop()
        if pc in seen:
            continue
        check(pc in ins, 'instruction boundary')
        seen.add(pc)
        i = ins[pc]
        if i.group(capstone.CS_GRP_JUMP):
            todo.append(i.operands[0].imm)
        if i.mnemonic not in ('jmp', 'ret') and pc+i.size < len(code):
            todo.append(pc+i.size)
    check(all(ins[p].mnemonic == 'nop' for p in ins.keys()-seen), 'reachability')
    print('CFG', len(seen), 'of', len(ins))


def unwind(node, obj, va, peer, code):
    key = '.gcc_except_table.vote_epoch'
    table = obj.get_section_by_name(key).data()
    rel = list(relocations(obj, '.eh_frame'))
    off, = [o for o, k, s, a in rel if (k, s, a) == (2, '.text.vote_epoch', 0)]
    check((off+9, 2, key, 0) in rel, 'LSDA PC32')
    data = obj.get_section_by_name('.eh_frame').data()
    size = word(data, off-8)+4
    raw = data[off-8:off-8+size]
    print('object FDE', raw.hex(), 'PC32 +8 text +17 LSDA', table.hex())
    neighbor, cie, _ = node.frame(peer)
    other = node.read('.eh_frame', neighbor, 21)
    check(other[16] == 4, 'peer augmentation')
    lsda = neighbor+17+word(other, 17)-len(table)
    f = neighbor-size
    check(f == node.index[va], 'adjacent FDE')
    target = node.read('.eh_frame', f, size)
    print('target FDE', hex(f), target.hex(), 'CIE', hex(cie), 'LSDA', hex(lsda))
    check(target[:4] == raw[:4] and target[12:17] == raw[12:17] and
          target[21:] == raw[21:] and word(target, 4) == f+4-cie and
          word(target, 8) == va-f-8 and word(target, 17) == lsda-f-17, 'FDE')
    actual = node.read('.gcc_except_table', lsda, len(table))
    check(actual == table, 'LSDA')
    cfg(code, actual)


def dynamic(node, slots, resume):
    rel = {r['r_offset']: r['r_addend'] for r in
           node.elf.get_section_by_name('.rela.dyn').iter_relocations()
           if r['r_info_type'] == 8 and r['r_offset'] in slots}
    check(rel == slots, 'relative slots')
    jump = node.read('.plt', resume, 6)
    check(jump[:2] == b'\xff\x25', 'PLT')
    plt = node.elf.get_section_by_name('.rela.plt')
    symbols = node.elf.get_section(plt['sh_link'])
    r, = [r for r in plt.iter_relocations() if r['r_offset'] == resume+6+word(jump, 2)]
    check(r['r_info_type'] == 7 and symbols.get_symbol(r['r_info_sym']).name ==
          '_Unwind_Resume', 'resume')
    print('RELATIVE', [(hex(k), hex(v)) for k, v in sorted(rel.items())],
          'resume', jump.hex(), hex(r['r_offset']))


def verify(node, objects):
    obj, raw, fields = model(objects, 'vote_epoch')
    _, other, peers = model(objects, 'vote_withdrawal')
    calls(raw, fields)
    calls(other, peers)
    va = node.incoming(0x44d7f10, 1234, 0x44d80c1)
    peer = node.incoming(0x44d7b10, 1015, 0x44d7df5)
    check((va, peer) == (0x3f0e920, 0x3f0eb10), 'state targets')
    witness = node.body(peer, len(other))
    compare(other, witness, peers)
    check(len(fields) == 7 and [r[1:] for r in fields[1:]] ==
          [r[1:] for r in peers[1:]], 'shared symbols')
    bindings = {s: peer+o+word(witness, o)-a for o, _, s, a in peers[1:]}
    free, first, second, drop, resume, panic = bindings.values()
    dynamic(node, {free: 0x635de30, panic: 0x1680cab}, resume)
    node.body(first, 938)
    node.body(second, 834)
    cleanup = node.body(drop, 139)
    check(cleanup[118] == 0xe8 and drop+123+word(cleanup, 119) == second, 'cleanup')
    # Find the tracker from compiler bytes, ignoring the numeric spelling of its symbol.
    name = fields[0][2]
    _, tracker, refs = model(objects, name)
    base, text = node.sections['.text']
    anchor = tracker[:refs[0][0]]
    check(len(anchor) >= 200 and text.count(anchor) == 1, 'unique prefix')
    tracker_va = base + text.index(anchor)
    compare(tracker, node.body(tracker_va, len(tracker)), refs)
    bindings[name] = tracker_va
    code = node.body(va, len(raw))
    predict(raw, code, va, fields, bindings)
    unwind(node, obj, va, peer, code)
    reject('tracker displacement', lambda: predict(raw, flip(code, 51), va, fields, bindings),
           'field 0x33')
    reject('peer iterator swap', lambda: predict(raw, code, va, fields,
           {**bindings, fields[2][2]: second}), 'field 0x117')
    reject('opcode', lambda: predict(raw, flip(code, 50), va, fields, bindings), 'outside RELA')
    print('PASS epoch 7/7 fields 488/488 at inferred placements')


if __name__ == '__main__':
    print(SHA, subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip())
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        verify(Node(), build(Path(tmp).resolve() / 'probe'))
