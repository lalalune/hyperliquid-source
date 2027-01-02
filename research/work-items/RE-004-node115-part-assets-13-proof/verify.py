"""Static RE-004 comparison. Run from repository root with Python 3."""
import hashlib
import json
import struct
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
packet = Path(__file__).resolve().parent
root = packet.parents[2]
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
caller, leaf, chain, extend = 0x2c47660, 0x2d55b30, 0x22b2a70, 0x2317530
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True


def sha(data):
    return hashlib.sha256(data).hexdigest()


def decode(data, va):
    ins = {i.address: i for i in decoder.disasm(data, va)}
    assert sum(i.size for i in ins.values()) == len(data)
    return ins


def show(i):
    print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")


def check_caller(ins):
    # The two fall-through regions, including the out-of-line cleanup.
    ranges = [(0x2c479a3, 0x2c479ad), (0x2c47d5a, 0x2c47ebd),
              (0x2c481ca, 0x2c482c0)]
    chosen = [i for a, b in ranges for pc, i in ins.items() if a <= pc < b]
    edges = [(i.mnemonic, i.op_str) for i in chosen if i.group(cs.CS_GRP_JUMP)
             or i.group(cs.CS_GRP_CALL)]
    assert edges == [
        ('jmp', '0x2c48472'), ('ja', '0x2c479a3'), ('call', hex(leaf)),
        ('ja', '0x2c479a3'), ('call', hex(leaf)), ('call', hex(chain)),
        ('jbe', '0x2c481ca'), ('jmp', '0x2c48296'), ('je', '0x2c482c0'),
        ('ja', '0x2c48296'), ('call', hex(leaf)), ('call', hex(extend)),
        ('je', '0x2c482c0'), ('jbe', '0x2c48204'), ('je', '0x2c479a3'),
        ('call', 'qword ptr [rip + 0x38971e5]'), ('jmp', '0x2c479a3')]
    for i in chosen:
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].imm in ins
    assert [i.op_str for i in chosen if i.mnemonic == 'cmp'] == [
        f'{x}, 0x2710' for x in ('qword ptr [rax + 0x20]', 'qword ptr [rax + 0x40]',
                               'rbx', 'qword ptr [r13 + 0x18]', 'qword ptr [r13 + 0x38]')]
    assert ins[0x2c479a3].op_str == 'r13w, 0x158'
    # Check the descriptor moves as pairs of loads and stores.
    for begin, end, dst in [(0x2c47e0a, 0x2c47e5d, 0xf0), (0x2c48211, 0x2c48264, 0x250)]:
        regs, copied = {}, {}
        for i in chosen:
            if begin <= i.address < end:
                a, b = i.operands
                mem = a if a.type == cs.CS_OP_MEM else b
                assert i.mnemonic.startswith('mov') and i.reg_name(mem.mem.base) == 'rsp'
                assert not mem.mem.index and a.size == b.size
                if a.type == cs.CS_OP_REG:
                    regs[a.reg] = (b.mem.disp, b.size)
                else:
                    copied[a.mem.disp - dst] = regs[b.reg]
        assert copied == {n: (0x70+n, min(16, 72-n)) for n in range(0, 72, 16)}
    for i in chosen:
        if i.op_str.endswith((', 1', ', eax')) or 'xmm' in i.op_str:
            continue
        show(i)


def role(symbol):
    if ('RawVecInner' in symbol and 'do_reserve_and_handle' in symbol
            and 'btree3map' in symbol and 'Iterator4next' in symbol):
        raise ValueError('ambiguous symbol role: ' + symbol)
    if 'RawVecInner' in symbol and 'do_reserve_and_handle' in symbol:
        return 'reserve'
    if 'btree3map' in symbol and 'Iterator4next' in symbol:
        return 'next'
    raise ValueError(symbol)


def peer_bindings(data):
    peer = packet.parent / 'RE-007-i3916-assets-l1map-key-chain'
    record = json.loads((peer/'records.json').read_text())['records'][0]
    assert record['start'] == chain and sha(data) == record['target_body_sha256']
    obj = (peer/'bodies.bin').read_bytes()[:len(data)]
    assert sha(obj) == record['source_body_sha256']
    ins = decode(data, chain)
    slots, bindings = set(), {'next': [], 'reserve': []}
    for r in record['relocations']:
        off = r['offset']
        slots.update(range(off, off+r['width']))
        if r['kind'] == 4 and 'alloc' in r['symbol'] and (
                'btree3map' in r['symbol'] or 'RawVecInner' in r['symbol']):
            assert r['width'] == 4 and r['addend'] == -4
            call = ins[chain+off-1]
            assert call.mnemonic == 'call' and call.bytes[0] == 0xe8
            show(call)
            bindings[role(r['symbol'])].append(call.operands[0].imm)
    assert all(a == b or n in slots for n, (a, b) in enumerate(zip(obj, data)))
    assert [len(v) for v in bindings.values()] == [4, 1]
    assert all(len(set(v)) == 1 for v in bindings.values())
    return {k: v[0] for k, v in bindings.items()}


def compare(obj, relocations, bindings, target, verbose=False):
    # Compare immutable slices and independently predicted ELF PLT32 fields.
    cursor = 0
    for r in relocations:
        off = r['offset']
        assert r['kind'] == 4 and r['addend'] == -4 and obj[off-1] == 0xe8
        assert obj[cursor:off] == target[cursor:off] and obj[off:off+4] == bytes(4)
        name = role(r['symbol'])
        field = struct.pack('<i', bindings[name] + r['addend'] - (extend + off))
        if verbose:
            print(f"+{off:#x} R_X86_64_PLT32 -4 {name} {bindings[name]:#x}",
                  field.hex(), target[off:off+4].hex(), r['symbol'])
        if field != target[off:off+4]:
            raise ValueError('peer displacement mismatch')
        cursor = off+4
    assert obj[cursor:] == target[cursor:]


def main():
    path = root/'artifacts/node/115/hl-node'
    with path.open('rb') as f:
        assert hashlib.file_digest(f, 'sha256').hexdigest() == digest
        elf = ELFFile(f)
        text = elf.get_section_by_name('.text')
        frame = elf.get_section_by_name('.eh_frame')
        assert elf['e_machine'] == 'EM_X86_64' and frame['sh_addr'] == frame['sh_offset']
        print('RE-004 #3908 node115', digest, 'capstone', cs.__version__)
        bodies = {}
        for va, size, offset in [(caller, 23689, 0x118c3e4), (leaf, 191, 0xd94580),
                                 (chain, 1418, 0x10eae5c), (extend, 292, 0xcff1f0)]:
            # Indexed .eh_frame file offsets, PC-relative signed data4.
            f.seek(offset)
            length, back, rel, extent = struct.unpack('<IIiI', f.read(16))
            assert frame['sh_offset'] <= offset+4-back < offset
            assert offset+4+length <= frame['sh_offset']+frame['sh_size']
            assert offset+8+rel == va and extent == size
            pos = va-text['sh_addr']
            assert 0 <= pos <= text['sh_size']-size
            f.seek(text['sh_offset']+pos)
            bodies[va] = f.read(size)
            print(f'FDE {offset:#x} {va:#x}+{size}', sha(bodies[va]))
    check_caller(decode(bodies[caller], caller))
    bindings = peer_bindings(bodies[chain])
    windows = json.loads((root/'research/catalogue/byte-coverage.json').read_bytes())['windows']
    for name, addr in bindings.items():
        row, = [w for w in windows if w['start'] == addr]
        assert row['raw_equal'] and name in row['label']
        with path.open('rb') as f:
            f.seek(text['sh_offset']+addr-text['sh_addr'])
            assert sha(f.read(row['bytes'])) == row['target_body_sha256']
        print(name, row['id'], row['bytes'], row['target_body_sha256'])
    src = packet.parent/'RE-001-node115-alloc-l1map-key-extend'
    obj = (src/'bodies.bin').read_bytes()
    assert sha(obj) == '871261110217c66e511469ce6c1712df592649d06b59832fee563be22a961898'
    fn, = json.loads((src/'records.json').read_text())['functions']
    rels = fn['relocations']
    assert [r['offset'] for r in rels] == [45, 148]
    target = bodies[extend]
    assert len(obj) == len(target) == fn['length']
    print('object', obj.hex())
    print('target', target.hex())
    diff = [n for n, (x, y) in enumerate(zip(obj, target)) if x != y]
    print('raw differences', diff)
    assert diff == [45, 46, 148, 149, 150]
    compare(obj, rels, bindings, target, True)
    print('placed 292/292 no masks')
    for name in bindings:
        try:
            compare(obj, rels, {**bindings, name: bindings[name]+1}, target)
        except ValueError as e:
            assert str(e) == 'peer displacement mismatch'
            print('rejected corrupt placement', name, '+1')
        else:
            raise AssertionError(name)
    # Corrupt the recorded symbol, leaving both machine code inputs intact.
    wrong = [dict(rels[0], symbol=rels[1]['symbol']), rels[1]]
    try:
        compare(obj, wrong, bindings, target)
    except ValueError as e:
        assert str(e) == 'peer displacement mismatch'
        print('rejected corrupt relocation record: next substituted for reserve')
    else:
        raise AssertionError('incorrect relocation accepted')
    for i in decode(target, extend).values():
        if i.mnemonic == 'call' or i.address in (0x2317574, 0x231757f, 0x2317591,
                                                0x23175ad, 0x23175b1):
            show(i)


if __name__ == '__main__':
    main()
