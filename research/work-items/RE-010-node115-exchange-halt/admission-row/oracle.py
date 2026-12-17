"""Use the parent fixture setup, then select two admission caller slices."""
import struct
from collections import Counter


def replay(p, patches=None):
    ctx, d, x = p["ctx"], p["d"], p["x"]
    m = d.machine(patches)
    step = m.step
    sp = d.sp
    mem = m.memory
    seen = set()

    def until(pc, stops):
        for _ in range(1000):
            if pc in stops:
                return pc
            if pc not in m.cache:
                m.cache[pc] = x.decode(m.read_code, pc)
            if 0x2c47660 <= pc < 0x2c4d2e9:
                seen.add(pc)
            pc = step(m.cache[pc])
        raise AssertionError(hex(pc))

    class Done(Exception):
        pass

    def admission(ins):
        assert ins.va == 0x2c48f3c
        m.real.add(0x2c66560)
        r = m.regs
        r[x.RDI], r[x.RSI], r[x.RBP] = sp+0x70, d.owner, ctx["action"]+8
        dest = until(0x2c47902, {0x2c47927, 0x2c47ebd})
        tag = r[x.R13] & 0xffff
        record[:2] = struct.pack("<H", tag)
        assert r[x.RSP] == sp
        if dest == 0x2c47927:
            row = r[x.RBX]
            assert tag == 0x1a2 and row in (d.rows, d.rows+0x510)
            record[2] = int(row != d.rows)
            record[3] = mem.read(row+0x50, 8)
            # Enter the loop with one reference and either expected PDI.
            for expected in range(2):
                r[x.R13], r[x.RBP], r[x.R15] = d.out+0x380, 0, sp+0x70
                mem.write(r[x.R13], 8, ctx["action"]+8)
                r[x.R12] = expected
                edge = until(0x2c485d7, {0x2c485d0, 0x2c48612})
                assert r[x.RSP] == sp and r[x.RBP] == 8
                if edge == 0x2c48612:
                    assert r[x.R13] & 0xffff == 0xf8
                    record[4+expected] = 0xf8
        elif tag == 0x68:
            ptr, length = struct.unpack("<QQ", mem.bytes_at(sp+0x80, 16))
            assert length == case[6]
            if length:
                record[6:6+length] = mem.bytes_at(ptr, length)
        else:
            assert tag in (0x158, 0x156)
        raise Done

    m.step = admission
    records = []
    for case in p["cases"]:
        record = bytearray(108)
        try:
            ctx["oracle"](m, case)
        except Done:
            records.append(bytes(record))
        else:
            raise AssertionError("admission did not finish")
    if not patches:
        for pc in sorted(seen):
            ins = m.cache[pc]
            print(hex(pc), m.read_code(pc, ins.size).hex(), ins.op)
        print("admission cases", Counter(r[:6].hex() for r in records))
    return records
