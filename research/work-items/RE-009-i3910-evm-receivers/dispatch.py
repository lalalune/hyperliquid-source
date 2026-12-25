"""Read the linked Bytes methods and follow the returned table across promotion and cleanup."""
import json

from proof import (
    BYTES, EMPTY, EVEN, FREE, Flow, JEM, MALLOC, MUT, ODD, SHARED, STATIC, TARGET,
    by_address, detail, direct, exits, flow, hexes, methods, origins, require, sha, straight,
    table_ref, verify_ops, via_rip,
)

BASE = (STATIC, SHARED, ODD, EVEN, MUT)
PROMOTE = 0x161BEC0


def linked(b):
    data = json.loads((BYTES / "linked-comparison.json").read_text())
    text = (BYTES / "linked-text.bin").read_bytes()
    layout = data["text_layout"]
    require(data["target_sha256"] == TARGET and sha(text) == layout["sha256"]
            and text == b.image.body(0x161b860, 0x161dcf0 - 0x161b860), "linked bytes crate")
    t = data["tables"]
    require(t["first"] == STATIC and len(t["pointers"]) == 58, "source pointer group")
    slots = {STATIC + offset: (8, value) for offset, value in t["pointers"]}
    require({a: x for a, x in b.rela.items() if STATIC <= a < t["stop"]} == slots,
            "Bytes relocation group")
    requests = {PROMOTE}
    tables = {}
    for table in (*BASE, EMPTY):
        tables[hex(table)] = methods.vtable(b, table)
        if table in BASE:
            requests.update(slots[table + off][1] for off in range(0, 40, 8))
    native = json.loads((JEM / "linked-comparison.json").read_text())
    require(native["target_sha256"] == TARGET, "native target")
    symbols = {}
    for rows, selected in ((data["records"] + data["previously_covered"], requests),
                           (native["records"], {MALLOC, FREE})):
        index = {r["start"]: r for r in rows}
        for addr in sorted(selected):
            record = index[addr]
            require(sha(b.image.body(addr, b.image.fdes[addr]["end"] - addr)) == record["sha256"],
                    "linked source body")
            symbols[hex(addr)] = record["builds"][0]["symbol"]
    require(symbols[hex(MALLOC)] == "_rjem_malloc" and symbols[hex(FREE)] == "_rjem_sdallocx",
            "allocation pair")
    return dict(tables=tables, symbols=symbols, linked_text=layout, checked_relative_slots=len(slots))


def static_table(b, addr, methods_row):
    clone, drop = (int(methods_row[key], 16) for key in ("clone", "drop"))
    g = flow(b, clone)
    expected = {0: "mov rax, rdi", 3: "mov qword ptr [rdi + 8], rdx",
                7: "mov qword ptr [rdi + 0x10], rcx", 0xb: "mov qword ptr [rdi + 0x18], 0",
                0x1a: "mov qword ptr [rdi], rcx", 0x1d: "ret "}
    verify_ops(g, expected)
    require(len(g.code) == len(expected) + 1 and len(b.decode(drop)) == 1
            and b.decode(drop)[0].mnemonic == "ret", "static clone/drop")
    table_ref(g, 0x13, "rcx", addr)
    return [hex(addr), hex(clone), hex(drop)]


def alternatives(b):
    # Filter for two matching conversions, then independently decode clone and drop.
    # This census is deliberately *not* a type test for an arbitrary incoming object.
    starts = {a: v for a, (k, v) in b.rela.items() if k == 8 and v in b.image.fdes}
    groups = {a: tuple(starts[a + j] for j in range(0, 40, 8))
              for a in starts if all(a + j in starts for j in range(0, 40, 8))}
    statics = sorted(a for a, v in groups.items() if v[1:3] == groups[STATIC][1:3])
    rows = [static_table(b, a, methods.vtable(b, a)) for a in statics]
    require(len(rows) == len({r[1] for r in rows}) == len({r[2] for r in rows}) == 56
            and {STATIC, EMPTY} <= set(statics), "independent static variants")

    def body(a):
        return b.image.body(a, b.image.fdes[a]["end"] - a)

    # bytes.rs Owned<T> has a false is_unique stub and atomic clone. Look only
    # for the observed direct code shapes. Alternative implementations remain open.
    false_body = body(groups[STATIC][3])
    require(false_body == bytes.fromhex("31c0c3") and
            all(body(groups[a][3]) == false_body for a in statics), "static is_unique")
    other = {a: v for a, v in groups.items() if a not in statics and body(v[3]) == false_body}
    locked = [a for a, v in other.items() if any(i.mnemonic.startswith("lock ") for i in b.decode(v[0]))]
    require(len(other) == 199 and not locked, "additional direct locked clone")
    return dict(five_fde_windows=len(groups), static_table_clone_drop=rows,
                other_false_stub_windows=len(other), direct_lock_clone=hexes(locked))


def promotion(b):
    g = Flow(b, PROMOTE)
    checks = verify_ops(g, {
        0xe: "mov qword ptr [rsp + 8], rdx", 0x13: "mov qword ptr [rsp + 0x10], rsi",
        0x18: "mov rbp, r8", 0x1b: "sub rbp, rcx", 0x1e: "add rbp, r9",
        0x30: "mov r14, rdi", 0x33: "mov edi, 0x18", 0x47: "mov rbx, rax",
        0x4a: "mov qword ptr [rax], r13", 0x4d: "mov qword ptr [rax + 8], rbp",
        0x51: "mov qword ptr [rax + 0x10], 2", 0x59: "mov rax, qword ptr [rsp + 8]",
        0x5e: "mov rcx, qword ptr [rsp + 0x10]", 0x63: "lock cmpxchg qword ptr [rcx], rbx",
        0x68: "jne 0x161bf4f", 0x72: "mov qword ptr [r14 + 0x18], rbx",
        0x7d: "mov qword ptr [r14], rax", 0x8f: "lock inc qword ptr [rax + 0x10]",
        0x94: "jle 0x161bf9c", 0x9e: "mov qword ptr [r14 + 0x18], rax",
        0xa9: "mov qword ptr [r14], rax", 0xac: "mov esi, 0x18", 0xb1: "mov rdi, rbx"})
    checks.extend([direct(g, 0x38, MALLOC), direct(g, 0xdc, 0x161dce0)])
    for off in (0x7d, 0xa9):
        origins(g, off, "r14")
    for start, stop in ((0x47, 0x68), (0x6a, 0x8e), (0x8f, 0xc4)):
        straight(g, start, stop)
    tail = by_address(g, 0xc4)
    require(tail.mnemonic == "jmp" and b.dest(tail) == FREE, "CAS loser cleanup")
    refs = [table_ref(g, off, "rax", SHARED) for off in (0x76, 0xa2)]
    return dict(checks=checks, free=detail(tail), loads=refs,
                returns=exits(g, {0x7d: "CAS won", 0xa9: "CAS lost"}, [0x8e], tails=[0xc4]))


def clone_paths(b, tables):
    transitions = {STATIC: STATIC, EMPTY: EMPTY}
    rows = {}
    for table, ref, jump in ((SHARED, 0x10, 0x161bd14), (MUT, 0x20, 0x161cf64)):
        g = flow(b, int(tables[hex(table)]["clone"], 16))
        ops = verify_ops(g, {0: "mov rax, qword ptr [rsi]", 3: f"lock inc qword ptr [rax + {ref:#x}]",
                             8: f"jle {jump:#x}", 0x12: "mov qword ptr [rdi + 0x18], rax",
                             0x1d: "mov qword ptr [rdi], rax"})
        ops.append(direct(g, 0x25, 0x161dce0))
        straight(g, 0, 0x23)
        transitions[table] = table
        rows[hex(table)] = dict(load=table_ref(g, 0x16, "rax", table), checks=ops,
                                returns=exits(g, {0x1d: "already shared"}, [0x23]))
    for table, ptr, test, call, ret in ((ODD, "rcx", "cl", 0x37, 0x40), (EVEN, "rdx", "dl", 0x3b, 0x44)):
        g = flow(b, int(tables[hex(table)]["clone"], 16))
        ops = verify_ops(g, {
            1: "mov r9, rcx", 4: "mov r8, rdx", 7: f"mov {ptr}, qword ptr [rsi]",
            0xa: f"test {test}, 1", 0xd: f"jne {g.start + 0x31:#x}",
            0xf: f"lock inc qword ptr [{ptr} + 0x10]", 0x14: f"jle {g.start + ret + 1:#x}",
            0x1e: f"mov qword ptr [rdi + 0x18], {ptr}", 0x29: "mov qword ptr [rdi], rax",
            0x34: "mov rdx, rcx" if table == ODD else "and rcx, 0xfffffffffffffffe"})
        if table == EVEN:
            ops.extend(verify_ops(g, {0x31: "mov rcx, rdx"}))
        ops.extend([direct(g, call, PROMOTE), direct(g, ret + 1, 0x161dce0)])
        origins(g, call, "rdi")
        origins(g, call, "rsi", [(0, "rsi")])
        straight(g, 0, 0x30)
        straight(g, 0x31, ret)
        rows[hex(table)] = dict(load=table_ref(g, 0x22, "rax", SHARED), checks=ops,
                                returns=exits(g, {0x29: "already shared", call: "promote"}, [0x30, ret]))
        transitions[table] = SHARED
    return dict(rows=rows, promotion=promotion(b),
                returns={hex(k): hex(v) for k, v in sorted(transitions.items())})


def drop_paths(b, tables):
    rows = {}
    for table in (SHARED, ODD, EVEN, MUT):
        g = Flow(b, int(tables[hex(table)]["drop"], 16))
        dec, size, call, free, ret = {
            SHARED: (7, 0x2a, 0x27, 0x3e, 0x47), ODD: (0xc, 0x2b, 0x25, 0x48, 0x55),
            EVEN: (0xc, 0x2f, 0x2c, 0x43, 0x6c), MUT: (4, 0x23, 0x1d, 0x2e, 0x35),
        }[table]
        offset = 0x20 if table == MUT else 0x10
        cold = {SHARED: 0x40, ODD: 0x4e, EVEN: 0x65, MUT: 0x34}[table]
        checks = verify_ops(g, {
            1 if table == MUT else 4: "mov rbx, qword ptr [rdi]",
            dec: f"lock dec qword ptr [rbx + {offset:#x}]", dec+5: f"jne {g.start+cold:#x}",
            size: "mov esi, 0x28" if table == MUT else "mov esi, 0x18", ret: "ret "})
        jumps = [call, free]
        if table in (ODD, EVEN):
            vec = 0x32 if table == ODD else 0x45
            checks.extend(verify_ops(g, {7: "test bl, 1", 0xa: f"jne {g.start+vec:#x}"}))
            if table == EVEN:
                checks.extend(verify_ops(g, {vec: "and rbx, 0xfffffffffffffffe"}))
                jumps.append(0x5f)
                vec += 4
            checks.extend(verify_ops(g, {vec: "sub rsi, rbx", vec + 3: "add rsi, rdx"}))
        for off in jumps:
            i = by_address(g, off)
            require(i.mnemonic == ("call" if off == call else "jmp"), "free transfer")
            if table in (SHARED, EVEN) and off != 0x5f:
                load = 0x1e if table == SHARED else 0x23
                origins(g, off, i.op_str, [(load, "r14")])
                require(b.rela[via_rip(by_address(g, load))] == (8, FREE), "free load")
            else:
                require(b.dest(i) == FREE, "direct free")
            checks.append(detail(i))
        rows[hex(table)] = dict(checks=checks, nonfinal=hex(g.start+cold), refcount=hex(offset))
    return rows
