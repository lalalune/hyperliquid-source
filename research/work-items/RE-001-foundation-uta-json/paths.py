"""Follow actual Rust symbols to compare both enum paths, including name data."""


def trace(v, t, objects, frames, visitor, control, reverse):
    def lookup(objs, parent, offset):
        _, kind, sym, add = next(r for r in parent[2] if r[0] == offset)
        if not ((kind, add) == (4, -4)):
            raise AssertionError()
        (obj, fn), = [(o, f) for o in objs for f in o.funcs if f[0] == sym.name]
        return obj, fn

    def descriptor(obj, sym, base):
        slot, literal, expected = {
            0x64219b8: (0x26a13d0, 0x5f3f54, b"a tuple of size 2"),
            0x64242c0: (0x29b0410, 0x7da005, b"variant identifier"),
        }[base]
        j, pos, _ = obj.referent(sym, 0)
        if not (pos == 0 and obj.bytes(j) == t.read(base, 32)):
            raise AssertionError()
        (offset, (kind, method, addend)), = obj.relocs[j].items()
        if not ((offset, kind, addend) == (24, 1, 0) and t.rel[base+24] == slot):
            raise AssertionError()
        (owner, fn), = [(o, f) for o in objects for f in o.funcs if f[0] == method.name]
        if not (len(fn[1]) == frames[slot]["end"]-slot == 25):
            raise AssertionError()
        (off, k, text, d), = fn[2]
        if not ((off, k, d) == (14, 2, -4)):
            raise AssertionError()
        target = t.read(slot, 25)
        if not (fn[1][:14] == target[:14] and fn[1][18:] == target[18:]):
            raise AssertionError()
        if not (slot+18+v.i32(target, 14) == literal):
            raise AssertionError()
        section, start, _ = owner.referent(text, 0)
        if not (owner.bytes(section)[start:start+len(expected)] == expected == t.read(literal, len(expected))):
            raise AssertionError()
        print("vtable", hex(base), hex(slot), method.name, fn[1].hex(), target.hex(), hex(literal), expected)

    def check(parent, other, site, dest, mismatches=0):
        offset = site+1-parent[0]
        if not (site+5 <= frames[parent[0]]["end"]):
            raise AssertionError()
        call = t.read(site, 5)
        if not (call[0] == 0xe8 and site+5+v.i32(call, 1) == dest):
            raise AssertionError()
        obj, fn = lookup(objects, parent[1], offset)
        _, neg = lookup(control, other, offset)
        name, code, fields, _, _ = fn
        n = len(code)
        if not (n == len(neg[1]) == frames[dest]["end"]-dest):
            raise AssertionError()
        target = t.read(dest, n)
        print("E8", hex(site), call.hex(), hex(dest), name)
        rels = [dict(offset=x, width=4, kind=k, addend=d) for x, k, _, d in fields]
        stats = v.compare(code, target, rels)
        if not (stats["relocation_qualified"]):
            raise AssertionError()
        mask = {x+i for x, *_ in neg[2] for i in range(4)}
        bad = [i for i, b in enumerate(neg[1]) if i not in mask and b != target[i]]
        if not (len(bad) == mismatches):
            raise AssertionError()
        print(stats, "reversed", v.sha(neg[1]), bad)
        print("source", v.sha(code), "target", v.sha(target))
        counts, errors, _ = v.state.operand_check(t, obj, fn, dest)
        if not (not errors):
            raise AssertionError(errors)
        print(counts)
        if frames[dest].get("lsda"):
            v.unwind(obj, fn, t, frames[dest])
        names = []
        for off, k, sym, add in fields:
            if not (k in (2, 4, 9)):
                raise AssertionError()
            base = dest+off-add+v.i32(target, off)
            label = sym.name or obj.sections[sym["st_shndx"]].name
            print(hex(off), k, add, hex(base), label)
            if base in (0x64219b8, 0x64242c0):
                descriptor(obj, sym, base)
            if base == 0x64e08f8:
                if not (k == 9 and t.rel[base] == 0x5c56b60 and "parse_str" in label):
                    raise AssertionError()
            if mismatches and base in (0x601e91, 0x459218, 0x6443ac0):
                if not (k == 2):
                    raise AssertionError()
                names.append((base, add))
                owner = objects[3]
                ref, = owner.st.get_symbol_by_name(sym.name)
                j, pos, size = owner.referent(ref, 0)
                raw = owner.bytes(j)[pos:pos+size]
                if not (size == len(raw) and raw == t.read(base, size)):
                    raise AssertionError()
                if base != 0x6443ac0:
                    if not (raw == {0x601e91: b"technical", 0x459218: b"treasury"}[base]):
                        raise AssertionError()
                    if not (add == -4 or (add == 4 and raw[8:] == b"l")):
                        raise AssertionError()
                    continue
                if not (pos == 0 and size == 32 and set(owner.relocs[j]) == {0, 16}):
                    raise AssertionError()
                for at, (kind, text, d) in owner.relocs[j].items():
                    if not ((kind, d) == (1, 0)):
                        raise AssertionError()
                    ix, start, _ = owner.referent(text, d)
                    word = [b"technical", b"treasury"][at//16]
                    ptr = t.rel[base+at]
                    if not (int.from_bytes(raw[at+8:at+16], "little") == len(word)):
                        raise AssertionError()
                    if not (owner.bytes(ix)[start:start+len(word)] == word == t.read(ptr, len(word))):
                        raise AssertionError()
                    print("name slot", hex(base+at), hex(ptr), word)
        if mismatches:
            if not (names == [(0x601e91, -4), (0x601e91, 4), (0x459218, -4), (0x6443ac0, -4)]):
                raise AssertionError()
        return (dest, fn), neg

    pair, revpair = check((0x27a0000, visitor), reverse, 0x27a016f, 0x1df1600)
    kind, revkind = check(pair, revpair, 0x1df1765, 0x29ac430)
    check(kind, revkind, 0x29ac4af, 0x1e23d70, 34)
    check(kind, revkind, 0x29ac514, 0x1defce0, 40)
