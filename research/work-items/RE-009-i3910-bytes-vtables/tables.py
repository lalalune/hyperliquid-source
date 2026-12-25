"""Authenticate each surviving chain, including both tagged allocation paths."""
from census import (STATIC, EMPTY, SHARED, ODD, EVEN, MUT, STUBS, dispatch, methods, require, sha)
from proof import Flow, verify_ops

FAMILIES = {SHARED: "shared", ODD: "promotable", EVEN: "promotable", MUT: "mutable"}


def check_clone(b, table, addr):
    """Check the independent pointer and length stores of the result."""
    if table in (SHARED, MUT):
        verify_ops(Flow(b, addr), {0xa: "mov qword ptr [rdi + 8], rdx",
                                   0xe: "mov qword ptr [rdi + 0x10], rcx"})
    elif table in (ODD, EVEN):
        verify_ops(Flow(b, addr), {0x16: "mov qword ptr [rdi + 8], r8",
                                   0x1a: "mov qword ptr [rdi + 0x10], r9"})


def mapped(b, local, variants, limits):
    base = dispatch.linked(b)
    alt = dispatch.alternatives(b)
    statics = {int(a, 16) for a, _, _ in alt["static_table_clone_drop"]}
    require(statics == {a for a, v in local.items() if v[1:3] == local[STATIC][1:3]},
            "conversion pair with and without unwind filter")
    require({a for a in local if variants[a] not in ("-", "false")} == set(FAMILIES),
            "extra nonconstant signature")
    paths = dispatch.clone_paths(b, base["tables"])
    drops = dispatch.drop_paths(b, base["tables"])
    rows = {}
    for addr in sorted(statics | set(FAMILIES)):
        v = local[addr]
        family = FAMILIES.get(addr, "false")
        require(variants[addr] == family and limits[0] <= addr <= limits[1] - 40, "table location and shape")
        require(list(map(hex, v)) == methods.vtable(b, addr)["methods"], "five checked method slots")
        records = []
        for k in v:
            body = b.image.body(k, b.image.fdes[k]["end"] - k)
            records.append(dict(pc=hex(k), size=len(body), sha256=sha(body)))
        require(records[3]["sha256"] == sha(STUBS[family]), "is_unique complete image")
        check_clone(b, addr, v[0])
        result = SHARED if addr in (ODD, EVEN) else addr
        if addr in FAMILIES or addr in (EMPTY, STATIC):
            require(int(paths["returns"][hex(addr)], 16) == result, "promotion rule")
        rows[addr] = dict(methods=records, family="static" if addr in statics else family,
                          clone_returns=result)
    return statics, rows, dict(tables={hex(a): dict(r, clone_returns=hex(r["clone_returns"]))
                                      for a, r in rows.items()},
                               linked=base, clone_paths=paths, drop_paths=drops)


def domains(rows):
    returned = {r["clone_returns"] for r in rows.values()} | {EMPTY}
    require(returned == set(rows) - {EVEN, ODD} and len(rows) == 60, "normal return or fallback")
    require(all(row["clone_returns"] == (SHARED if a in (ODD, EVEN) else a) for a, row in rows.items()),
            "normal clone transition")
    def callbacks(tables, n):
        values = sorted({int(rows[a]["methods"][n]["pc"], 16) for a in tables})
        require(len(values) == len(tables), "distinct per-table callback")
        return list(map(hex, values))
    return dict(clone=callbacks(rows, 0), drop=callbacks(rows, 4), result=callbacks(returned, 4))


def promotion_values(b):
    from proof import origins
    g = Flow(b, dispatch.PROMOTE)
    result = verify_ops(g, {0x27: "mov r15, r9", 0x2a: "mov r12, r8",
                            0x6a: "mov qword ptr [r14 + 8], r12",
                            0x6e: "mov qword ptr [r14 + 0x10], r15",
                            0x96: "mov qword ptr [r14 + 8], r12",
                            0x9a: "mov qword ptr [r14 + 0x10], r15"})
    for off in (0x6a, 0x96):
        origins(g, off, "r12", [(0, "r8")])
        origins(g, off + 4, "r15", [(0, "r9")])
    return result
