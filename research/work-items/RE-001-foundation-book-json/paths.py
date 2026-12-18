"""Follow the value seed and the wire reader, including its expected-type method."""


def trace(v, t, objects, frames, visitor):
    def follow(fn, source_field, pc, dest):
        # The seed is unequal. Locate each call at its own offset.
        _, k, sym, d = next(r for r in fn[2] if r[0] == source_field)
        assert source_field == 0x9c and frames[pc]["end"] == 0x1dbd90a
        field = 0x97
        assert (k, d) == (4, -4) and t.read(pc+field-1, 1) == b"\xe8"
        assert pc+field+4+v.i32(t.read(pc+field, 4), 0) == dest
        obj = objects[0]
        child, = [f for f in obj.funcs if f[0] == sym.name]
        name, code, fields, _, _ = child
        assert len(code) == frames[dest]["end"]-dest
        target = t.read(dest, len(code))
        rels = [dict(offset=x, width=4, kind=k, addend=d) for x, k, _, d in fields]
        stats = v.compare(code, target, rels)
        assert stats["relocation_qualified"] and len(fields) == 98
        control = 0x1ea4410
        other = t.read(control, frames[control]["end"]-control)
        assert v.compare(code, other, rels)["relocation_qualified"]
        differences = [(hex(x), hex(dest+x-d+v.i32(target, x)), hex(control+x-d+v.i32(other, x)))
                       for x, k, s, d in fields
                       if dest+x-d+v.i32(target, x) != control+x-d+v.i32(other, x)]
        assert ("0x532", "0x22a8540", "0x22a2b50") in differences
        print("wire twin differing operands", differences)
        print(hex(pc+field-1), hex(dest), name, v.sha(code), v.sha(target), stats)
        counts, errors, _ = v.state.operand_check(t, obj, child, dest)
        assert not errors, errors
        print(counts)
        if frames[dest].get("lsda"):
            v.unwind(obj, child, t, frames[dest])
        for x, k, s, d in fields:
            base = dest+x-d+v.i32(target, x)
            resolved = t.rel[base] if k == 9 else base
            print(hex(x), k, d, hex(base), hex(resolved), s.name or obj.sections[s["st_shndx"]].name)
        return child

    field, k, sym, d = next(r for r in visitor[2] if r[0] == 0x13c)
    assert (k, d) == (4, -4)
    source_seed, = [f for f in objects[0].funcs if f[0] == sym.name]
    assert "next_value_seed" in source_seed[0] and len(source_seed[1]) == 356
    print("value seed mismatch", source_seed[0], v.sha(source_seed[1]), 356, 250)
    site = 0x279c67b
    assert t.read(site, 1) == b"\xe8" and site+5+v.i32(t.read(site+1, 4), 0) == 0x1dbd810
    # Check the spot book edge into this dispatcher, then the option arm downstream.
    for start, site, dest in [
        (0x1d7f620, 0x1d81c9b, 0x1e38090), (0x1e38090, 0x1e38152, 0x267d380),
        (0x267d380, 0x267d449, 0x1f18c40), (0x1f18c40, 0x1f194c4, 0x2d63b70),
        (0x2d85190, 0x2d853c5, 0x27b1410), (0x1dbd810, 0x1dbd8de, 0x2399cf0), (0x1f3ff10, 0x1f40441, 0x22a8540),
        (0x22a8540, 0x22a862f, 0x2d8d6c0), (0x22a2b50, 0x22a2c3f, 0x2d59440)
    ]:
        b = t.read(site, 5)
        assert start <= site <= frames[start]["end"]-5 and dest in frames
        assert b[0] == 0xe8 and site+5+v.i32(b, 1) == dest
        print("direct", hex(start), hex(site), b.hex(), hex(dest))
    reader = follow(source_seed, 0x9c, 0x1dbd810, 0x1f3ff10)
    assert "UserStateSerde" in reader[0] and "SpotMarket" in reader[0]
    obj = objects[0]
    fields = {}
    for x, k, s, d in reader[2]:
        if k == 2:
            assert d == -4
            fields[0x1f3ff10+x+4+v.i32(t.read(0x1f3ff10+x, 4), 0)] = s
    for base, word in ((0x5d1ffd, b"b"), (0x5d221c, b"r"), (0x5d3011, b"U"), (0x5d2405, b"u")):
        j, pos, _ = obj.referent(fields[base], 0)
        assert obj.bytes(j)[pos:pos+len(word)] == word == t.read(base, len(word))
        print("field", hex(base), word)
    desc = 0x6426410
    j, pos, _ = obj.referent(fields[desc], 0)
    assert pos == 0 and obj.bytes(j) == t.read(desc, 32)
    (at, (kind, method, add)), = obj.relocs[j].items()
    addr = t.rel[desc+at]
    assert (at, kind, add, addr) == (24, 1, 0, 0x2420530)
    (owner, fmt), = [(o, f) for o in objects for f in o.funcs if f[0] == method.name]
    (off, k, text, d), = fmt[2]
    assert (off, k, d) == (14, 2, -4)
    assert len(fmt[1]) == frames[addr]["end"]-addr == 25
    target = t.read(addr, 25)
    assert fmt[1][:14] == target[:14] and fmt[1][18:] == target[18:]
    word = b"struct UserStateSerde"
    j, pos, _ = owner.referent(text, 0)
    literal = addr+18+v.i32(target, 14)
    assert owner.bytes(j)[pos:pos+len(word)] == word == t.read(literal, len(word))
    print("vtable", hex(desc), hex(addr), method.name, fmt[1].hex(), target.hex(), hex(literal), word)
