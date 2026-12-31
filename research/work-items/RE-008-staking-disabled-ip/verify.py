"""Static node 115 comparison of the IPv4 payload below disabled_node_ips."""
from pathlib import Path
import json
import struct
import sys

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "research/work-items/RE-008-staking-json-state"))
from census import check_memcpy, load, masks, sha, state, tracker, unwind, visitors

IP, OCTET, ESCAPE = 0x25bd500, 0x25be0d0, 0x25bf330
RESERVE, GROW, BOUNDS, ERROR = 0x231e050, 0x231dc90, 0x1680cbf, 0x141e264
SIZES = {IP:382, OCTET:290, ESCAPE:552, RESERVE:142, GROW:233, BOUNDS:61, ERROR:21}
CALLS = {"format_u817":OCTET, "format_escaped_str_contents17":ESCAPE,
         "do_reserve_and_handle17":RESERVE, "finish_grow17":GROW}
GOT = {
    "ESCAPE17":(0x64e13d8, 0x946dcc), "HEX_DIGITS17":(0x64e13e0, 0x946ecc),
    "panic_bounds_check":(0x64df620, BOUNDS), "raw_vec12handle_error":(0x64df498, ERROR),
    "capacity_overflow":(0x64df6b0, 0x141e280), "handle_alloc_error":(0x64df490, 0x141e251),
    "7Display3fmt":(0x64e0a98, 0x1689420), "panic_fmt":(0x64df6b8, 0x1680e80),
    "_rjem_rallocx":(0x64df580, 0x635a790), "_rjem_realloc":(0x64df588, 0x635a7a0),
    "_rjem_mallocx":(0x64df590, 0x63577f0), "_rjem_malloc":(0x64df480, 0x6355830),
}
PAIRS = b"".join(b"%02d" % x for x in range(100))


def path(t):
    for a, site, dest in [(0x2c79fa0, 0x2c7a31a, 0x2ce51d0), (0x2ce51d0, 0x2ce51e4, 0x25b51c0),
                           (0x25b51c0, 0x25b5421, 0x26a7330), (0x26a7330, 0x26a7483, IP)]:
        op = tracker.instructions(t, a)[site]
        assert op.bytes[0] in (232, 233) and visitors.rel(t, site+1) == dest
        print(f"{a:#x}..{t.fde[a]:#x} {site:#x} {op.bytes.hex()} -> {dest:#x}")
    parent = tracker.instructions(t, 0x26a7330)
    assert t.fde[0x26a7330] - 0x26a7330 == 806
    assert parent[0x26a746d].op_str == "word ptr [rax + rsi], 0x203a"
    assert parent[0x26a733e].op_str == "r13, qword ptr [rsi + 0x18]"
    assert parent[0x26a7496].op_str == "qword ptr [r14 + 0x18], r13"
    for a, site, va, key in [(0x2ce51d0, 0x2ce51d8, 0x60ccc1, b"disabled_node_ips"),
                             (0x26a7330, 0x26a7429, 0x5f3ede, b"Ip")]:
        ins = tracker.instructions(t, a)
        assert ins[site].bytes[:3] == b"\x48\x8d\x35" and visitors.rel(t, site+3) == va
        assert ins[site+7].bytes == b"\xba" + struct.pack("<I", len(key))
        assert t.read(va, len(key)) == key
        print(hex(site), hex(va), key)


def referent(obj, sym, defs):
    if not obj.referent(sym, 0):
        obj, sym = defs[sym.name]
    i, p, n = obj.referent(sym, 0)
    assert n
    return obj, i, p, obj.bytes(i)[p:p+n]


def locations(t):
    rows = {}
    for addr in range(0x64327d0, 0x6432860, 24):
        _, size, line, col = struct.unpack("<QQII", t.read(addr, 24))
        assert t.rel[addr] == 0x446ecd and size == 65
        assert t.read(t.rel[addr], size).endswith(b"/serde_core/src/ser/impls.rs")
        rows[(line, col)] = addr
    assert len(rows) == 6
    return rows


def pc32(t, obj, sym, defs, loc):
    obj, i, p, data = referent(obj, sym, defs)
    if len(data) != 24:
        addr = {200:0x5f1383, 55:0x4400ef}[len(data)]
        assert data == t.read(addr, len(data))
        if len(data) == 200:
            assert data == PAIRS
        return addr, dict(size=len(data), digest=sha(data))
    kind, file, add = obj.relocs[i][p]
    assert kind == 1
    j, q, _ = obj.referent(file, add)
    _, n, line, col = struct.unpack("<QQII", data)
    assert obj.bytes(j)[q:q+n].endswith(b"/serde_core-1.0.229/src/ser/impls.rs")
    return loc[line, col], dict(line=line, column=col, path_suffix_only=True)


def compare(t, folder):
    funcs, defs = load(folder)
    loc = locations(t)
    roots = {}
    md = tracker.capstone.Cs(tracker.capstone.CS_ARCH_X86, tracker.capstone.CS_MODE_64)
    for size, delimiter, key_field, payload in [(850, "0x203a", 256, 342), (368, "0x3a", 69, 145)]:
        (obj, parent), = [pair for name, pair in funcs.items()
                   if "..NodeIp$GT$9serialize17" in name and len(pair[1][1]) == size]
        ins = {i.address:i for i in md.disasm(parent[1], 0)}
        assert any(i.mnemonic == "mov" and i.op_str.endswith("], "+delimiter) for i in ins.values())
        if size == 850:
            assert ins[0x167].op_str == "r13, qword ptr [rbx + 0x18]"
        key, = [s for x, k, s, add in parent[2] if x == key_field and k == 2 and add == -4]
        assert referent(obj, key, defs)[3] == b"Ip"
        assert ins[payload-1].mnemonic == "call"
        x, = [s.name for off, k, s, add in parent[2] if off == payload
              and k == 4 and add == -4 and "Ipv4Addr" in s.name]
        roots[size] = x
    assert len(set(roots.values())) == 2
    ip = funcs[roots[850]][1]
    alt = funcs[roots[368]][1]
    assert ip[1] == alt[1] and masks(ip[2], ip[1]) == masks(alt[2], alt[1])
    other, = [x[2].name for x in alt[2] if "format_escaped_str_contents" in x[2].name]
    names = {IP:roots[850]}
    records, bodies = [], bytearray()
    for a, size in SIZES.items():
        obj, (symbol, body, fields, section, pos) = funcs[names[a]]
        assert len(body) == size == t.fde[a]-a and pos == 0
        assert t.read(a+size, 1) == b"\xcc" or a+size in t.fde
        target = t.read(a, size)
        rows = masks(fields, body)
        assert visitors.matches(body, target, rows)
        assert not visitors.matches(body[:-1], target, rows)
        placed = bytearray(body)
        for row, (x, k, sym, add) in zip(rows, fields):
            label = sym.name
            if k == 4:
                dst, = [v for key, v in CALLS.items() if key in label]
                assert names.setdefault(dst, label) == label
            elif k == 2:
                dst, detail = pc32(t, obj, sym, defs, loc)
                row.update(detail)
            elif label == "memcpy":
                dst = 0x64df508
                row.update(check_memcpy(t, dst))
            else:
                if label.startswith("_rjem"):
                    dst, pointee = GOT[label]
                else:
                    (dst, pointee), = [v for key, v in GOT.items() if key in label]
                assert t.rel[dst] == pointee
                row["pointee"] = hex(pointee)
                if pointee in (0x946dcc, 0x946ecc):
                    data = referent(obj, sym, defs)[3]
                    assert len(data) == (256 if pointee == 0x946dcc else 16)
                    assert data == t.read(pointee, len(data))
                    row.update(size=len(data), digest=sha(data))
                else:
                    assert pointee in t.fde
                    if pointee in SIZES:
                        assert names.setdefault(pointee, label) == label
            row.update(symbol=label, destination=hex(dst))
            struct.pack_into("<i", placed, x, dst+add-(a+x))
        assert placed == target
        assert len({p for x, *_ in fields for p in range(x, x+4)}) == len(rows)*4
        if a == IP:
            assert [r["offset"] for r in rows if r["kind"] == 2] == [83,112]
            assert all(r["destination"] == "0x5f1383" for r in rows[:2])
            assert visitors.matches(body, t.read(0x25bd380, size), rows)
            assert placed != t.read(0x25bd380, size)
        # Alter the first bit of every byte. Only relocation bytes can escape
        # the masked comparison. The fully placed comparison must reject all.
        for p in range(size):
            bad = bytearray(placed)
            bad[p] ^= 1
            assert bad != target
            assert visitors.matches(body, bad, rows) == any(x <= p < x+4 for x, *_ in fields)
        records.append(dict(start=hex(a), end=hex(a+size), symbol=symbol, length=size,
                            raw_equal=sum(x == y for x,y in zip(body,target)),
                            raw_sha256=sha(body), placed_sha256=sha(placed),
                            offset=len(bodies), relocations=rows, unwind=unwind(t,a,obj,section)))
        bodies.extend(body)
    assert other != names[ESCAPE] and funcs[other][1][1] == funcs[names[ESCAPE]][1][1]
    return dict(target=state.SHA, records=records, node_ip_candidates=roots,
                alternate_escape=other), bytes(bodies)


if __name__ == "__main__":
    assert __debug__ and len(sys.argv) == 3
    t = state.Target()
    print("Linux x86-64 node #115", state.SHA)
    path(t)
    first, second = map(Path, sys.argv[1:])
    assert first.resolve() != second.resolve()
    result, raw = compare(t, first)
    assert (result, raw) == compare(t, second)
    encoded = (json.dumps(result, indent=2, sort_keys=True)+"\n").encode()
    for name, data in [("comparison.json", encoded), ("bodies.bin", raw)]:
        assert (HERE/name).read_bytes() == data
        print(name, sha(data))
    for row in result["records"]:
        print(row["start"], row["length"], "raw", row["raw_equal"], "fields",
              len(row["relocations"]), "CFI", len(bytes.fromhex(row["unwind"]["cfi"])))
    print("Both builds agree, placed bytes and CIE/CFI equal, no LSDA")
    print("Rejected truncations, wrong-twin placement and", len(raw), "single-byte changes after placement")
