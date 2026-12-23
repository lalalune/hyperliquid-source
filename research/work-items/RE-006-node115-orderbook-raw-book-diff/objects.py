"""Read function bodies and relocations, with literal contents and jump tables, from ELF objects."""
import struct


def objects(paths):
    """name -> list of (body, relocations)."""
    out = {}
    for p in paths:
        b = p.read_bytes()
        if b[:4] != b"\x7fELF":
            continue
        shoff = struct.unpack_from("<Q", b, 40)[0]
        size, num, strx = struct.unpack_from("<HHH", b, 58)
        sh = [struct.unpack_from("<IIQQQQIIQQ", b, shoff + i * size) for i in range(num)]

        def cstr(o):
            return b[o:b.index(0, o)].decode()

        names = [cstr(sh[strx][4] + s[0]) for s in sh]
        syms, rela = [], {}
        for s in sh:
            if s[1] == 2:
                for o in range(s[4], s[4] + s[5], 24):
                    n, _, _, ndx, val, _ = struct.unpack_from("<IBBHQQ", b, o)
                    syms.append((cstr(sh[s[6]][4] + n), ndx, val))
            elif s[1] == 4:
                rela[s[7]] = [struct.unpack_from("<QQq", b, o) for o in range(s[4], s[4] + s[5], 24)]
        for i, s in enumerate(sh):
            if s[1] != 1 or not s[2] & 4 or not names[i].startswith(".text."):
                continue
            rows = []
            for off, info, add in rela.get(i, []):
                name, ndx, val = syms[info >> 32]
                row = {"offset": off, "width": 4, "kind": info & 0xFFFFFFFF, "addend": add, "symbol": name}
                if 0 < ndx < num and sh[ndx][2] & 4:
                    row["symbol"] = name or names[ndx][6:]
                elif 0 < ndx < num and not sh[ndx][2] & 1:
                    t = sh[ndx]
                    start = val + add + 4
                    table = [(o - start, a) for o, inf, a in rela.get(ndx, [])
                             if inf & 0xFFFFFFFF == 2 and syms[inf >> 32][1] == i]
                    if table:
                        row["jump_table"] = [list(x) for x in sorted(table)]
                    else:
                        row["literal"] = b[t[4] + start:t[4] + t[5]].hex()
                rows.append(row)
            out.setdefault(names[i][6:], []).append((b[s[4]:s[4] + s[5]], rows))
    return out
