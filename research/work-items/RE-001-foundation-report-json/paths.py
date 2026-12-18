"""Resolve the value seed, structure visitor and expected-type string."""


def trace(v, t, objects, frames, visitor):
    obj = objects[0]

    def follow(fn, field, pc, dest):
        _, k, sym, d = next(r for r in fn[2] if r[0] == field)
        assert (k, d) == (4, -4) and t.read(pc+field-1, 1) == b"\xe8"
        assert pc+field+4+v.i32(t.read(pc+field, 4), 0) == dest
        child, = [f for f in obj.funcs if f[0] == sym.name]
        name, code, fields, _, _ = child
        assert len(code) == frames[dest]["end"]-dest
        target = t.read(dest, len(code))
        rels = [dict(offset=x, width=4, kind=k, addend=d) for x, k, _, d in fields]
        stats = v.compare(code, target, rels)
        assert stats["relocation_qualified"]
        print(hex(pc+field-1), hex(dest), name, v.sha(code), v.sha(target), stats)
        counts, errors, _ = v.state.operand_check(t, obj, child, dest)
        assert not errors, errors
        print(counts)
        if frames[dest].get("lsda"):
            v.unwind(obj, child, t, frames[dest])
        for x, k, s, d in fields:
            base = dest+x-d+v.i32(target, x)
            print(hex(x), k, d, hex(base), s.name or obj.sections[s["st_shndx"]].name)
        return child

    seed = follow(visitor, 0x130, 0x27a3430, 0x1dbcd70)
    reader = follow(seed, 0x91, 0x1dbcd70, 0x1f2feb0)
    fields = {}
    for x, k, s, d in reader[2]:
        if k == 2:
            assert d == -4
            fields[0x1f2feb0+x+4+v.i32(t.read(0x1f2feb0+x, 4), 0)] = s
    for base, word in ((0x459e8c, b"time"), (0x5d359e, b"version")):
        j, pos, _ = obj.referent(fields[base], 0)
        assert obj.bytes(j)[pos:pos+len(word)] == word == t.read(base, len(word))
        print("field", hex(base), word)
    desc = 0x6421f88
    j, pos, _ = obj.referent(fields[desc], 0)
    assert pos == 0 and obj.bytes(j) == t.read(desc, 16)
    (at, (kind, text, add)), = obj.relocs[j].items()
    assert (at, kind, add) == (0, 1, 0)
    expected = b"struct PublisherVisorVersionReport with 2 elements"
    assert int.from_bytes(t.read(desc+8, 8), "little") == len(expected)
    j, pos, _ = obj.referent(text, 0)
    assert obj.bytes(j)[pos:pos+len(expected)] == expected == t.read(t.rel[desc], len(expected))
    print("expected", hex(desc), hex(t.rel[desc]), expected)
    desc = 0x6426150
    j, pos, _ = obj.referent(fields[desc], 0)
    assert pos == 0 and obj.bytes(j) == t.read(desc, 32)
    (at, (kind, method, add)), = obj.relocs[j].items()
    addr = t.rel[desc+at]
    assert (at, kind, add, addr) == (24, 1, 0, 0x2c7d530)
    (owner, fmt), = [(o, f) for o in objects for f in o.funcs if f[0] == method.name]
    (off, k, text, d), = fmt[2]
    assert (off, k, d) == (14, 2, -4)
    assert len(fmt[1]) == frames[addr]["end"]-addr == 25
    target = t.read(addr, 25)
    assert fmt[1][:14] == target[:14] and fmt[1][18:] == target[18:]
    word = expected.split(b" with")[0]
    j, pos, _ = owner.referent(text, 0)
    literal = addr+18+v.i32(target, 14)
    assert owner.bytes(j)[pos:pos+len(word)] == word == t.read(literal, len(word))
    print("vtable", hex(desc), hex(addr), method.name, fmt[1].hex(), target.hex(), hex(literal), word)
