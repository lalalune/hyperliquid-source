"""Static table, call and unwind controls for both value paths."""
import struct


def trace(v, t, objects, frames):
    def edge(a, b):
        code = t.read(a, t.fde[a] - a)
        i, = [p for p in range(len(code)-4) if code[p] == 0xe8 and a+p+5+v.i32(code, p+1) == b]
        print("call", hex(a), hex(a+i), code[i:i+5].hex(), hex(b))

    def table(a, labels):
        for i, name in enumerate(labels.split()):
            slot = a + 16*i
            n = int.from_bytes(t.read(slot+8, 8), "little")
            if not (n == len(name) and t.read(t.rel[slot], n) == name.encode()):
                raise AssertionError()
            print(hex(slot), hex(t.rel[slot]), n, name)

    def lea(site, dest):
        code = t.read(site, 7)
        if not (code[:2] in (b"\x48\x8d", b"\x4c\x8d") and code[2] & 0xc7 == 5):
            raise AssertionError()
        if not (site + 7 + v.i32(code, 3) == dest):
            raise AssertionError()
        print("lea", hex(site), code.hex(), hex(dest))

    edge(0x2789770, 0x1e3d700)
    edge(0x1e3d700, 0x2675fd0)
    edge(0x2675fd0, 0x1f5ab90)
    lea(0x2676083, 0x5f6e9a)
    lea(0x267608a, 0x643b200)
    if not (t.read(0x5f6e9a, 13) == b"DelayedAction"):
        raise AssertionError()
    if not (t.read(0x2676075, 11) == bytes.fromhex("b90d00000041b906000000")):
        raise AssertionError()
    table(0x643b200, "user action id is_frontend expires_after broadcaster")
    for site in (0x2676030, 0x2676149, 0x22f9bc3):
        code = t.read(site, 7)
        if not (code[1] == 0x69 and v.i32(code, 3) == 328):
            raise AssertionError()
        print("stride", hex(site), code.hex())
    edge(0x278b6a0, 0x25d9d70)
    table(0x6432bd8, "Requested TradingUser StakingUser")
    table(0x6432b18, "staking_user trading_user")
    lea(0x25d9e69, 0x5f0014)
    jumps = [0x5f0014 + x for x in struct.unpack("<4i", t.read(0x5f0014, 16))]
    if not (jumps == [0x25d9e79, 0x25d9f8a, 0x25d9e9b, 0x25d9ed3]):
        raise AssertionError()
    print("variant table", list(map(hex, jumps)))
    for start, fields in zip(jumps, [0x6432b18, 0x6432b18, 0x6432b28]):
        lea(start, fields)

    def compare(unit, fn, a):
        obj = objects[unit]
        symbol, code, fields, _, _ = fn
        n = len(code)
        if not (a+n == frames[a]["end"]):
            raise AssertionError()
        rels = [dict(offset=x, width=4, kind=k, addend=d) for x, k, _, d in fields]
        stats = v.compare(code, t.read(a, n), rels)
        if not (stats["relocation_qualified"]):
            raise AssertionError()
        print("helper only", hex(a), symbol, stats)
        counts, errors, _ = v.state.operand_check(t, obj, fn, a)
        if not (not errors):
            raise AssertionError(errors)
        print(counts)
        if unit == 3:
            v.unwind(obj, fn, t, frames[a])
        for off, kind, sym, add in fields:
            dest = a+off-add+v.i32(t.read(a+off, 4), 0)
            name = sym.name or obj.sections[sym["st_shndx"]].name
            print(hex(off), kind, add, hex(dest), name)
            yield dest, name.removeprefix(".text.")

    visitor, = [f for f in objects[3].funcs if "visit_map" in f[0] and "11StakingLink" in f[0] and "4Rows" in f[0]]
    reader = visitor[2][2][2].name
    fn, = [f for f in objects[3].funcs if f[0] == reader.removeprefix(".text.")]
    needed = {0x1e224b0, 0x1df0040, 0x1e00510, 0x1e04fa0, 0x1e08f90}
    for dest, symbol in compare(3, fn, 0x25d9d70):
        if dest in needed:
            edge(0x25d9d70, dest)
            child, = [f for f in objects[0].funcs if f[0] == symbol]
            list(compare(0, child, dest))
            needed.remove(dest)
    if not (not needed):
        raise AssertionError()

    # Compare the equal-shaped cleanup pair independently of the map reader.
    # Each has its own E8 from the target. Neither enters the registry here.
    for unit, addr in [(3, 0x2774f80), (9, 0x22f9b80)]:
        if unit == 3:
            edge(0x2789770, addr)
        drop, = [f for f in objects[unit].funcs if 'drop_in_placeT' in f[0]
                 and '13DelayedAction' in f[0] and '4Time' in f[0] and len(f[1]) == 195]
        calls = list(compare(unit, drop, addr))
        if not ([a for a, sym in calls if '6Action' in sym] == [0x2309b80, 0x2309b80]):
            raise AssertionError()
        if not (all('drop_in_place' in sym for a, sym in calls if a == 0x2309b80)):
            raise AssertionError()
    for site in [0x27899fd]:
        code = t.read(site, 5)
        if not (code[0] == 0xe8 and site+5+v.i32(code, 1) == 0x22f9b80):
            raise AssertionError()
        print("call", hex(site), code.hex(), hex(0x22f9b80))
