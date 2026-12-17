"""Static dispatch from the actual entry, stopping before the halt flag arm."""
from collections import Counter
import struct


def replay(ctx, cases, patches=None, membership=None):
    d, x = ctx["d"], ctx["x"]
    sp, action = d.sp, ctx["action"]
    m = d.machine(patches)
    step, mem = m.step, m.memory
    seen = set()

    class Done(Exception):
        pass

    def enter(ins):
        assert ins.va == 0x2c48f3c
        r = m.regs
        m.real.add(0x2c66560)
        # Keep the parent metadata arrays separate from the expanded schema.
        schema = d.out + 0xf00
        mem.write(d.rows+0x510+0x4a0, 8, schema)
        mem.copy(schema, d.out+0x900, 24)
        mem.put_bytes(schema+0x70, bytes([case[2]])*20)
        caller = bytearray([case[2]]*20)
        if case[109] < 20:
            caller[case[109]] ^= 1
        mem.put_bytes(d.out+0x390, caller)
        mem.write(action, 1, 3)
        r[x.RDI], r[x.RSI], r[x.RDX], r[x.RCX] = d.out, d.owner, d.out+0x390, action
        r[x.RSP] = sp+0x778

        def permit(cpu):
            assert r[x.RDI] == schema+0x50
            assert mem.bytes_at(r[x.RSI], 20) == caller
            r[x.RAX] = case[110]

        m.calls[0x469e170] = permit
        m.calls[0x44e0810] = lambda cpu: None
        if membership:
            membership(m, schema, caller, case)
        pc = 0x2c47660
        for _ in range(3000):
            if pc in (0x2c47ebd, 0x2c483eb, 0x2c48f3c):
                assert r[x.RSP] == sp
                tag = r[x.R13] & 65535
                if pc == 0x2c48f3c:
                    tag = 0x1a2
                    record[4:] = mem.bytes_at(sp+0x2bc, 20)
                record[:2] = struct.pack("<H", tag)
                raise Done
            if pc == 0x2c48393:
                record[2] = 1
            if pc == 0x2c48594:
                record[3] = r[x.RDX]
            if pc not in m.cache:
                m.cache[pc] = x.decode(m.read_code, pc)
            if 0x2c47660 <= pc < 0x2c4d2e9:
                seen.add(pc)
            pc = step(m.cache[pc])
        raise AssertionError(hex(pc))

    m.step = enter
    records = []
    for case in cases:
        record = bytearray(24)
        try:
            ctx["oracle"](m, case[:109])
        except Done:
            records.append(bytes(record))
        else:
            raise AssertionError("dispatch incomplete")
    if not patches:
        for pc in sorted(seen):
            ins = m.cache[pc]
            print(hex(pc), m.read_code(pc, ins.size).hex(), ins.op)
        print("outcomes", Counter(r[:4].hex() for r in records))
    return b"".join(records)
