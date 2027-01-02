"""Offline, immutable ELF comparison for the decimal fallback caller."""
import hashlib
import io
import os
from pathlib import Path
import struct
import subprocess

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
ITEMS = PACKET.parent
ROOT = ITEMS.parents[1]
os.chdir(ROOT)
BUILD = Path('work/a09/build').resolve()
HARNESS = ITEMS / 'RE-010-node115-l1-shared-decimal-fallback-byte-match/harness'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
CALLER, PEER, KERNEL, DROP = 0x43099f0, 0x4303f20, 0x5c43c60, 0x42320d0
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def check(ok, why):
    if not ok:
        raise ValueError(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def build():
    print(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip(),
          'capstone', cs.__version__, 'pyelftools', elftools.__version__)
    subprocess.run(['cargo', '+1.95.0', 'build', '-q', '-j2', '--offline', '--locked',
                    '--release', '--manifest-path', HARNESS / 'Cargo.toml'], check=True,
                   env=dict(os.environ, RUSTFLAGS='-C save-temps', CARGO_TARGET_DIR=str(BUILD)))
    objs = list((BUILD / 'release/deps').glob('l1_shared_decimal-*.rcgu.o'))
    callers = []
    for path in objs:
        with path.open('rb') as f:
            obj = ELFFile(f)
            for sec in obj.iter_sections():
                if sec.name.startswith('.rela.text._ZN17l1_shared_decimal13parse_decimal17h'):
                    syms = obj.get_section(sec['sh_link'])
                    rels = [(r['r_offset'], r['r_info_type'], r['r_addend'],
                             syms.get_symbol(r['r_info_sym']).name) for r in sec.iter_relocations()]
                    callers.append((obj.get_section(sec['sh_info']).data(), sorted(rels)))
    (body, rels), = callers
    check(len(body) == 502 and len(rels) == 9, 'object shape')
    check(rels[3][3] == rels[4][3], 'split constant')
    data = []
    for path in objs:
        with path.open('rb') as f:
            obj = ELFFile(f)
            for sym in obj.get_section_by_name('.symtab').get_symbol_by_name(rels[3][3]) or []:
                if sym['st_shndx'] != 'SHN_UNDEF':
                    start = sym['st_value']
                    data.append(obj.get_section(sym['st_shndx']).data()[start:start+sym['st_size']])
    constant, = data
    check(constant == bytes(16), 'Decimal zero')
    print('ET_REL parse_decimal', body.hex())
    print('ET_REL shared constant', constant.hex())
    return body, rels, constant


def read(elf, section, va, size):
    s = elf.get_section_by_name(section)
    check(size >= 0, section + ' size')
    off = va - s['sh_addr']
    check(0 <= off <= s['sh_size'] - size, section)
    elf.stream.seek(s['sh_offset'] + off)
    return elf.stream.read(size)


def frames(elf):
    # Index gives candidate FDE addresses. Decode each pcrel sdata4 pair again.
    for va, fde, size in [(CALLER, 0x12993e8, 502), (PEER, 0xe979dc, 309),
                          (KERNEL, 0xfde080, 1453), (DROP, 0x1298948, 842),
                          (0x16876b0, 0xcc3810, 1402), (0x5c44210, 0xfde0cc, 210),
                          (0x635de30, 0x102d9c8, 165)]:
        raw = read(elf, '.eh_frame', fde, 16)
        length, back, delta, span = struct.unpack('<IIiI', raw)
        check(length >= 12 and fde+4-back in (0xca6ed8, 0x103d604)
              and (fde+8+delta, span) == (va, size), 'FDE')
        print('FDE', hex(fde), raw.hex(), hex(va), span)


def trace(ins):
    print(hex(ins.address), ins.bytes.hex(), (ins.mnemonic + " " + ins.op_str).rstrip())


def peer_symbols(code, template):
    slots = {171: KERNEL, 211: None, 222: None, 269: DROP}
    dest = {}
    for ins in md.disasm(code, PEER):
        i = ins.address - PEER
        if ins.mnemonic == 'call':
            check(ins.imm_size == 4, 'peer call')
            off, va = i + ins.imm_offset, ins.operands[0].imm
        elif any(o.type == cs.CS_OP_MEM and o.mem.base == cs.x86.X86_REG_RIP for o in ins.operands):
            check(ins.mnemonic == 'mov' and ins.disp_size == 4, 'peer load')
            off, va = i + ins.disp_offset, ins.address + ins.size + ins.disp
        else:
            continue
        check(off in slots and slots[off] in (None, va), 'peer callee')
        dest[off] = va
        trace(ins)
    check(dest.keys() == slots.keys() and dest[222] == dest[211]+8, 'peer split')
    fields = {j for i in slots for j in range(i, i+4)}
    check(len(code) == len(template) == 309 and all(a == b for i, (a, b)
          in enumerate(zip(code, template)) if i not in fields), 'peer shape')
    return dest[211]-4, dest[269]


def imports(elf):
    got = elf.get_section_by_name('.got')
    entries = list(struct.iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data()))
    result = {}
    for name, va in [('from_str_exact', 0x5c44210), ('FromStr8from_str', 0x16876b0),
                     ('_rjem_sdallocx', 0x635de30)]:
        slot, = [p for p, info, a in entries if info == 8 and a == va
                 and 0 <= p-got['sh_addr'] < got['sh_size']]
        print(name, hex(slot), 'RELATIVE', hex(va))
        result[name] = slot
    tab = elf.get_section_by_name('.rela.plt')
    syms = elf.get_section(tab['sh_link'])
    (index, slot), = [(i, r['r_offset']) for i, r in enumerate(tab.iter_relocations())
                      if r['r_info_type'] == 7 and syms.get_symbol(r['r_info_sym']).name == '_Unwind_Resume']
    stub = elf.get_section_by_name('.plt')['sh_addr'] + 16*(index+1)
    ins = next(md.disasm(read(elf, '.plt', stub, 6), stub))
    check(ins.bytes[:2] == b'\xff\x25' and stub+6+ins.disp == slot, 'PLT')
    trace(ins)
    result['_Unwind_Resume'] = stub
    return result


def predict(body, rels, anchors):
    # Compare spans, never write into the object or the node.
    chunks = []
    last = 0
    for off, kind, addend, name in rels:
        key, = [k for k in anchors if k in name]
        expected = 2 if key == 'anon.' else 9 if key in (
            'from_str_exact', 'FromStr8from_str', '_rjem_sdallocx') else 4
        check(kind == expected and last <= off and body[off:off+4] == bytes(4), 'RELA')
        value = struct.pack('<i', anchors[key]+addend-(CALLER+off))
        print('RELA', off, kind, addend, name, hex(anchors[key]), value.hex())
        chunks.extend([body[last:off], value])
        last = off+4
    return b''.join(chunks + [body[last:]])


def compare(expected, actual):
    check(expected == actual, 'caller bytes')


def reject(label, fn, reason):
    try:
        fn()
    except ValueError as err:
        check(str(err) == reason, 'wrong rejection')
        print('rejected', label, reason)
        return
    raise ValueError('accepted '+label)


def main():
    body, rels, constant = build()
    image = Path('artifacts/node/115/hl-node').read_bytes()
    check(sha(image) == SHA, 'node digest')
    print('node115', SHA)
    elf = ELFFile(io.BytesIO(image))
    frames(elf)
    template = (ITEMS / 'RE-008-node115-decimal-from-f64/bodies.bin').read_bytes()
    check(sha(template) == 'e6f72683d5dbccfc8ab491866d760cfed771e59faa8595ad97aad61fe996c57b',
          'peer object')
    peer = read(elf, '.text', PEER, 309)
    zero, drop = peer_symbols(peer, template)
    check(read(elf, '.rodata', zero, len(constant)) == constant, 'peer data')
    anchors = imports(elf)
    anchors.update({'anon.': zero, 'drop_in_place$LT$status..Status': drop,
                    'base2_to_decimal': KERNEL})
    prediction = predict(body, rels, anchors)
    print('predicted sha256', sha(prediction))
    actual = read(elf, '.text', CALLER, 502)
    compare(prediction, actual)
    old = (ITEMS / 'RE-010-i3914-l1-shared-relocations-wave1/placed.bin').read_bytes()[3366:3868]
    check(sha(old) == '0886dbd8c97ab3754f6f23fee75cfa1582ae7d76047e67f6a5b83470616f98c6', 'baseline')
    for label, data in [('object', body), ('registered', old), ('predicted', prediction)]:
        diff = [i for i, pair in enumerate(zip(data, actual)) if pair[0] != pair[1]]
        print(label, 502-len(diff), '/502 differences', diff)
    instructions = list(md.disasm(actual, CALLER))
    starts = {i.address for i in instructions}
    check(sum(i.size for i in instructions) == 502, 'decode')
    for ins in instructions:
        if ins.group(cs.CS_GRP_JUMP):
            check(ins.operands[0].type == cs.CS_OP_IMM and ins.operands[0].imm in starts, 'CFG')
        if ins.mnemonic in ('call', 'ret') or ins.disp_size == 4 or ins.group(cs.CS_GRP_JUMP):
            trace(ins)
    bad = bytearray(peer)
    bad[269] ^= 1
    reject('peer drop displacement bit 0', lambda: peer_symbols(bytes(bad), template), 'peer callee')
    for off in [317, 328, 375]:
        bad = bytearray(actual)
        bad[off] ^= 1
        reject('held-out field +'+str(off), lambda: compare(prediction, bad), 'caller bytes')


if __name__ == '__main__':
    main()
