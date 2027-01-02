"""Check the set reader reached by the visitor and follow its two selector paths."""


def trace(v, t, regular, limited, frames):
    def call(site, target):
        ins = t.read(site, 5)
        if not (ins[0] == 0xe8 and site+5+v.i32(ins, 1) == target):
            raise AssertionError()
        print("call", hex(site), ins.hex(), hex(target))

    call(0x278ed6d, 0x1e39250)
    call(0x1e3937c, 0x2417d70)
    call(0x2417dfa, 0x1e21fc0)
    call(0x2417e59, 0x1deba10)
    call(0x1e22089, 0x23c6720)
    call(0x1debabf, 0x23c6720)
    call(0x2d84595, 0x27ac6c0)
    call(0x27ac82d, 0x1e2f110)
    call(0x1e2f229, 0x1d77620)
    if not (t.read(0x1e393b0, 7) == bytes.fromhex('4589c141c1e104')):
        raise AssertionError()
    if not (t.read(0x1e2f24c, 4) == bytes.fromhex('41c1e003')):
        raise AssertionError()
    print("stride shifts", 4, 3)
    base = 0x642f400
    ref = 0x23c6832
    if not (t.read(ref, 3) == b"\x4c\x8d\x05" and ref+7+v.i32(t.read(ref+3, 4), 0) == base):
        raise AssertionError()
    names = "Perp Spot Token Pdi ActivateDexAbstraction ActivateUnifiedAccount AllBoleTokens"
    for i, name in enumerate(names.split()):
        slot = base+16*i
        n = int.from_bytes(t.read(slot+8, 8), "little")
        if not (n == len(name) and t.read(t.rel[slot], n) == name.encode()):
            raise AssertionError()
        print(hex(slot), hex(t.rel[slot]), n, name)

    def reader(objs):
        outer, = [f for f in objs[3].funcs if "AbstractionKind" in f[0] and "4Rows" in f[0]
                  and "visit_map" in f[0] and "StrRead" in f[0]]
        return outer[2][2][2].name

    symbol = reader(regular)
    if not (symbol == reader(limited) and "15AbstractionKind" in symbol):
        raise AssertionError()
    alternate, = [f for f in limited[0].funcs if f[0] == symbol]
    if not (len(alternate[1]) == 862):
        raise AssertionError()
    print("limit 60 set reader", symbol, len(alternate[1]), v.sha(alternate[1]))

    def helper(unit, name, a, jumps, objs=regular):
        obj = objs[unit]
        f, = [f for f in obj.funcs if f[0] == name.removeprefix(".text.")]
        sym, code, fields, _, _ = f
        n = len(code)
        if not (frames[a]["end"] == t.fde[a] == a+n):
            raise AssertionError()
        rels = [dict(offset=x, width=4, kind=k, addend=d) for x, k, _, d in fields]
        stats = v.compare(code, t.read(a, n), rels)
        if not (stats["relocation_qualified"]):
            raise AssertionError()
        counts, errors, _ = v.state.operand_check(t, obj, f, a)
        if not (not errors and counts["jump-table"] == jumps):
            raise AssertionError(errors)
        print("default helper" if objs is regular else "limit 60 helper", hex(a), sym, v.sha(code), stats, counts)
        if a in (0x1e39250, 0x2417d70):
            v.unwind(obj, f, t, frames[a])
        children = {}
        for x, k, s, d in fields:
            if not (k in (2, 4, 9)):
                raise AssertionError()
            if not (d == (28 if (a, x, k) == (0x2417d70, 0xfb, 2) else -4)):
                raise AssertionError()
            dest = a+x+4+v.i32(t.read(a+x, 4), 0)
            label = s.name or obj.sections[s["st_shndx"]].name
            print(hex(x), k, d, hex(dest), label)
            if dest == base:
                j, off, size = obj.referent(s, 0)
                if not (off == 0 and size == 112 and obj.bytes(j) == t.read(base, size)):
                    raise AssertionError()
                if not (set(obj.relocs[j]) == set(range(0, size, 16))):
                    raise AssertionError()
                for pos, (kind, text, add) in obj.relocs[j].items():
                    ix, at, length = obj.referent(text, add)
                    if not ((kind, add) == (1, 0)):
                        raise AssertionError()
                    expected = names.split()[pos//16].encode()
                    if not (obj.bytes(ix)[at:at+length] == expected):
                        raise AssertionError()
            if dest in (0x64237c0, 0x6420058):
                owner = regular[0]
                ref = s if unit == 0 else owner.st.get_symbol_by_name(s.name)[0]
                j, off, _ = owner.referent(ref, 0)
                if not (off == 0 and owner.bytes(j) == t.read(dest, 32)):
                    raise AssertionError()
                (slot, (kind, method, add)), = owner.relocs[j].items()
                if not ((slot, kind, add) == (24, 1, 0)):
                    raise AssertionError()
                target = t.rel[dest+slot]
                if not (target == {0x64237c0: 0x26a13f0, 0x6420058: 0x5c4f180}[dest]):
                    raise AssertionError()
                if not (target in frames and "3fmt" in method.name):
                    raise AssertionError()
                print("vtable", hex(dest), hex(target), method.name)
            children[dest] = label
        return children

    sequence = helper(0, symbol, 0x1e39250, 1)
    kind = helper(3, sequence[0x2417d70], 0x2417d70, 2)
    string = helper(0, kind[0x1e21fc0], 0x1e21fc0, 0)
    mapping = helper(0, kind[0x1deba10], 0x1deba10, 0)
    if not (string[0x23c6720] == mapping[0x23c6720]):
        raise AssertionError()
    helper(3, string[0x23c6720], 0x23c6720, 1)

    call(0x278fcdd, 0x2d8bb30)
    call(0x2d8bc21, 0x27d1e50)
    call(0x2d8bd65, 0x27caaf0)
    obj = limited[3]
    outer, = [f for f in obj.funcs if "5Token" in f[0] and "3Wei" in f[0]
              and "4User" in f[0] and "4Rows" in f[0] and "visit_map" in f[0]]
    nested, = [f for f in obj.funcs if f[0] == outer[2][2][2].name.removeprefix(".text.")]
    if not ((len(nested[1]), t.fde[0x2d8bb30]-0x2d8bb30) == (1743, 1735)):
        raise AssertionError()
    print("inner extent mismatch", nested[0], len(nested[1]), v.sha(nested[1]), 1735)
    for marker, va in (("visit_map", 0x27caaf0), ("visit_seq", 0x27d1e50)):
        name, = [(s.name or obj.sections[s["st_shndx"]].name) for _, _, s, _ in nested[2]
                 if marker in (s.name or obj.sections[s["st_shndx"]].name)]
        helper(3, name, va, 0, limited)
