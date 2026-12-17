"""Synthetic permission rows for both #115 lookup representations."""
import struct


def fixture(d, visited, m, schema, caller, case):
    x, mem = d.x, m.memory
    layout, mode = case[110:112]
    table, node, users = schema+0x50, d.out+0x1100, d.out+0x1300
    m.real.update([0x469e170, 0x35bf6c0, 0x4552d70])
    mem.statics[0x64dfb50] = 0x64dfb50

    def compare(cpu):
        r = cpu.regs
        assert r[x.RDX] in (19, 20) and mem.bytes_at(r[x.RDI], 20) == caller
        key = mem.bytes_at(r[x.RSI], r[x.RDX])
        identity = caller[:r[x.RDX]]
        r[x.RAX] = ((identity > key) - (identity < key)) & 0xffffffff

    m.slots[0x64dfb50] = compare
    keys = [11, 13, 0] if mode == 0 else [11, 12, 13, 0]
    if layout:
        mem.put_bytes(table, struct.pack("<4Q", 1 << 63, node, 0, len(keys)))
        mem.write(node+0x112, 2, len(keys))
        mem.put_bytes(node+0x114, bytes(keys))
    else:
        mem.put_bytes(table, struct.pack("<4Q", 8, node, 7, len(keys)))

    def set_node(at, values):
        mem.write(at+0xe6, 2, len(values))
        for i, n in enumerate(values):
            mem.put_bytes(at+8+20*i, bytes([n])*19+bytes([n ^ int(mode == 2)]))

    set_node(users, [13])
    set_node(users+0x200, range(1, 13, 2))
    set_node(users+0x400, range(15, 27, 2))
    mem.put_bytes(users+0xe8, struct.pack("<QQ", users+0x200, users+0x400))
    mem.write(users+0x600+0xe6, 2, 1)
    mem.put_bytes(users+0x608, caller)
    for i, key in enumerate(keys):
        if layout:
            entry = node+8+24*i
        else:
            entry = node+32*((7+i) % 8)
            mem.write(entry, 1, key)
            entry += 8
        if key != 12:
            value = (users+0x600, 0, 1)
        elif mode == 1:
            value = (0, 0, 0)
        else:
            value = (users, 1, 13)
        mem.put_bytes(entry, struct.pack("<3Q", *value))
    visited.update(m.cache)
