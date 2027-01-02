"""Find the token drop table from rustc PC32 addends, without its LEA."""
from pathlib import Path
import struct
import sys
import capstone

sys.path.insert(0, str(Path(__file__).resolve().parents[2] /
                       'RE-009-i3923-bridge-message-token-fold-115'))
import verify as v

TOKEN = 0x3d8fae0
VECTOR = 0x3d93f40


def functions(root):
    found = {}
    for obj in sorted(Path(root, 'release/deps').glob('bridge_hashes_probe.bridge_hashes_probe.*.rcgu.o')):
        for name, body, rels in v.functions(obj):
            if 'drop_in_place' not in name or 'Token' not in name:
                continue
            if len(body) == 401 and 'Vec' not in name:
                va = TOKEN
            elif len(body) == 192 and 'Vec' in name:
                va = VECTOR
            else:
                continue
            assert va not in found
            found[va] = obj, name, body, rels
    assert set(found) == {TOKEN, VECTOR}
    return found


def dispatch(t, built):
    obj, name, body, rels = built[TOKEN]
    table = '.rodata.' + name
    ref, = [r for r in rels if r['kind'] == 2]
    assert ref['symbol'] == table and ref['addend'] == -4
    data = obj.read_bytes()
    secs = v.sections(data)
    blocks = {s['name']: data[s['offset']:s['offset']+s['size']] for s in secs}
    original = blocks[table]
    assert original == ref['const'] == bytes(36)
    symbols = list(struct.iter_unpack('<IBBHQQ', blocks['.symtab']))
    offsets = []
    for off, info, add in struct.iter_unpack('<QQq', blocks['.rela'+table]):
        sym = symbols[info >> 32]
        assert secs[sym[3]]['name'] == '.text.'+name
        assert info & 0xffffffff == 2 and off == 4*len(offsets)
        offsets.append(sym[4]+add-off)
        print('PC32', off, sym[4], add, 'branch', hex(TOKEN+offsets[-1]))
    assert len(offsets) == 9
    ro, = [s for s in t.secs if s['name'] == '.rodata']
    start = ro['address']
    pool = t.at(start, ro['size'])[1]
    # Solve S + A - P for P from each possible aligned first word.
    candidates = [start+i*4 for i, (word,) in enumerate(
        struct.iter_unpack('<i', pool[:len(pool)//4*4]))
        if word+start+i*4 == TOKEN+offsets[0] and i*4+36 <= len(pool)]
    print('aligned first hits', list(map(hex, candidates)))

    def place(base):
        return struct.pack('<9i', *(TOKEN+x-base for x in offsets))

    base, = [a for a in candidates if t.at(a, 36)[1] == place(a)]
    actual = t.at(base, 36)[1]
    print(table, hex(base), original.hex(), place(base).hex(), actual.hex())
    code = t.body(TOKEN)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    ins = {i.address: i for i in md.disasm(code, TOKEN)}
    assert len(code) == len(body) == sum(i.size for i in ins.values())
    assert code[11:27] == body[11:27] and code[31:40] == body[31:40]
    assert ref['offset'] == 27 and t.operand(TOKEN+27) == base
    for i in ins.values():
        if TOKEN+11 <= i.address < TOKEN+40:
            print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)
    assert code[11:18].hex() == '0fb6074883f808' and code[18:20] == b'\x0f\x87'
    default = t.operand(TOKEN+20)
    for tag, dest in enumerate([TOKEN+x for x in offsets]+[default]):
        i = ins[dest]
        print(tag, hex(dest), i.bytes.hex(), i.mnemonic, i.op_str)
    for index in range(9):
        wrong = bytearray(place(base))
        wrong[index*4] ^= 1
        assert wrong != actual
    assert place(base+4) != actual
    print('raw equal', actual.count(0), 'placed 36/36, 9 mutations and wrong base rejected')
    return base, actual


if __name__ == '__main__':
    target = v.Target()
    print(v.TARGET_SHA, capstone.__version__, hex(TOKEN), hex(target.fde[TOKEN]))
    first, second = [dispatch(target, functions(root)) for root in sys.argv[1:]]
    assert first == second
