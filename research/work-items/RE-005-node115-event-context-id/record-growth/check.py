from edges import node, exe, target, built, read, dest, symbol, pair, follow
import struct

def frame(address, start, n):
    raw = read(node, address, 16)
    delta, length = struct.unpack_from('<iI', raw, 8)
    print('FDE', hex(address), raw.hex(), hex(start), n)
    assert (address+8+delta, length) == (start, n)

def slot(elf, pc):
    b = read(elf, pc, 6)
    assert b[:2] == b'\xff\x15'
    return dest(pc, b, 2)

def copy(elf, pc):
    addr = slot(elf, pc)
    r, = [r for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
          if r['r_offset'] == addr]
    name = elf.get_section_by_name('.dynsym').get_symbol(r['r_info_sym']).name
    print(hex(pc), hex(addr), name)
    assert (r['r_info_type'], name, r['r_addend']) == (6,'memcpy',0)

frame(0x132dc48, 0x51ca4e0, 740)
frame(0xca6ed8+0x314020, 0x5962a80, 100)
frame(0xca6ed8+0x3144c4, 0x5963650, 233)
a, n = symbol('6ledger6append')
b = read(exe,a,n)
print('append',hex(a),b.hex())
assert b[8:17].hex() == '4c8b77104c3b37750f'
assert read(node,0x51ca51f,12).hex() == '4c8bb7c00000004939c67516'
slots = slot(node,0x51ca538),slot(exe,a+23)
follow(slots,0x5962a80,'8grow_one17')
copy(node,0x51ca55d)
copy(exe,a+48)
finish, err = pair(0xca6ed8+0x314020,0x5962a80,100,'8grow_one17',[54,96])
assert finish == (0x5963650,symbol('11finish_grow17')[0])
print('finish_grow',list(map(hex,finish)),233,symbol('11finish_grow17')[1])
follow(err,0x141e264,'12handle_error')
for t,s in (slots,err):
    expected = built[s]
    built[s] ^= 1
    try:
        follow((t,s),target[t],'8grow_one17' if t==slots[0] else '12handle_error')
    except AssertionError:
        print('redirect rejected')
    else:
        raise AssertionError
    built[s] = expected
x = read(node,0x5962a80,100)
y = bytearray(read(exe,built[slots[1]],100))
for idx in (40,46,63):
    y[idx] ^= 1
    assert [i for i in range(100) if i not in (*range(54,58),*range(96,100)) and x[i]!=y[i]] == [idx]
    y[idx] ^= 1
print('PASS 92/92 outside fields, alignment, stride and branch corruptions distinguished')
