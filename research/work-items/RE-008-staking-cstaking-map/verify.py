"""RE-008 #3928. Compare complete mismatched CStaking visitors and their dispatch."""
import argparse
from collections import Counter
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import re
import struct

import capstone

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
spec = importlib.util.spec_from_file_location(
    "state", ROOT / "research/work-items/RE-008-alt-state-decoders/census.py")
state = importlib.util.module_from_spec(spec)
spec.loader.exec_module(state)

CASES = [
    (0x182ac30, 21490, 0x19123b0, 0x19124ed, 0x1914762, 0x4abcb4, 0x18be120, 0x19ccaf0),
    (0x2fb0a00, 21580, 0x31db850, 0x31db98d, 0x31ddc02, 0x654d90, 0x3046740, 0x31d5e50),
]
FORMATS = {"missing": b"\x0fmissing field `\xc0\x01`\0",
           "duplicate": b"\x11duplicate field `\xc0\x01`\0"}
OPTIONAL = {"jvt", "retired_signers", "native_token_reserve", "disabled_validators",
            "disabled_node_ips", "validator_to_state", "lsc", "gms", "vms"}
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def sha(data):
    return sha256(data).hexdigest()


def instructions(code, start):
    ops = {q.address: q for q in MD.disasm(code, start)}
    assert b"".join(q.bytes for q in ops.values()) == code
    return ops


def field(q):
    return q.address + q.size - 4


def destination(q):
    return field(q) + 4 + int.from_bytes(q.bytes[-4:], "little", signed=True)


def partitions(labels):
    return [labels.index(x) for x in labels]


def inspect(code, a, tables, read, custom, callee):
    ops = instructions(code, a)
    calls = {}
    diagnostics = {}
    refs = []
    for x, op in ops.items():
        if op.mnemonic == "lea" and "rip" in op.op_str:
            refs.append(op)
        if op.mnemonic != "call":
            continue
        calls[x-a] = callee(op)
        if calls[x-a] != custom:
            continue
        key, fmt, template = refs[-3:]
        kind, = [k for k, data in FORMATS.items() if read(template, len(data)) == data]
        store = ops[key.address+key.size]
        size = ops[store.address+store.size]
        assert key.op_str.startswith("rax, [rip") and template.op_str.startswith("rsi, [rip")
        assert size.mnemonic == store.mnemonic == "mov"
        n = int(size.op_str.split(", ")[1], 0)
        name = read(key, n).decode("ascii")
        assert len(name) == n and re.fullmatch("[a-z_]+", name)
        assert key.address not in diagnostics
        diagnostics[key.address] = dict(name=name, kind=kind, fmt=fmt.address-a,
                                        template=template.address-a, call=x-a)
    assert Counter(d["kind"] for d in diagnostics.values()) == {"duplicate": 26, "missing": 17}
    marker, nested, arms = tables
    assert list(map(len, tables)) == [225, 18, 27]
    assert all(x in ops for table in tables for x in table)
    assert len(set(arms)) == 27
    branches = []
    for n, x in enumerate(arms[:26]):
        q = ops[x]
        guard = []
        while q.mnemonic in ("mov", "movabs", "cmp"):
            guard.append(q.mnemonic + " " + re.sub(r"rsp \+ 0x[0-9a-f]+", "rsp + slot", q.op_str))
            q = ops[q.address+q.size]
        assert guard[-1].startswith("cmp ") and q.mnemonic in ("je", "jne")
        dest = int(q.op_str, 16)
        d = diagnostics[dest]
        assert d["kind"] == "duplicate"
        cursor = ops[q.address+q.size]
        while cursor.mnemonic != "call" and not cursor.mnemonic.startswith("j"):
            cursor = ops[cursor.address+cursor.size]
        direct = cursor.mnemonic == "call"
        assert direct == (n not in (2, 13))
        branches.append(dict(key=d["name"], reader=cursor.address-a if direct else None, arm=x-a, jump=q.address-a, duplicate=dest-a,
                             guard=guard + [q.mnemonic], raw=code[x-a:q.address+q.size-a].hex()))
    names = {b["key"] for b in branches}
    assert len(names) == 26 and OPTIONAL <= names
    assert {d["name"] for d in diagnostics.values() if d["kind"] == "missing"} == names - OPTIONAL
    q = ops[arms[-1]]
    block = []
    for _ in range(8):
        block.append(q)
        q = ops[q.address+q.size]
    assert [i.mnemonic for i in block] == ["mov", "lea", "mov", "mov", "call", "cmp", "je", "jmp"]
    assert block[3].op_str == "edx, 1" and block[5].op_str.endswith(", 9")
    assert all(int(i.op_str, 16) in ops for i in block[-2:])
    unknown = calls[block[4].address-a]
    return dict(keys=branches, diagnostics={x-a: d for x, d in diagnostics.items()},
                marker=[x-a for x in marker], nested=[x-a for x in nested],
                unknown=dict(arm=arms[-1]-a, edge=unknown, call=block[4].address-a,
                             successors=[int(i.op_str, 16)-a for i in block[-2:]]),
                calls=calls)


def compiled(folder):
    path, = (folder / "x86_64-unknown-linux-gnu/release/deps").glob(
        "alt_state_decode_bin-*.alt_state_decode-*.alt_state_decode.*-cgu.00.rcgu.o.rcgu.o")
    obj = state.Obj(path)
    fn, = [f for f in obj.funcs if all(tag in f[0] for tag in
           ("8CStaking", "9visit_map", "9MapAccess", "13ReadRefReader"))]
    name, code, fields, section, pos = fn
    assert pos == 0
    rel = {x: (k, s, add) for x, k, s, add in fields}
    k, sym, add = rel[255]
    i, p, _ = obj.referent(sym, add+4)
    assert k == 2 and p == 972 and len(obj.relocs[i]) == 270
    ops = instructions(code, 0)
    starts = {obj.referent(s, d+4)[1] for x, k, s, d in fields if s["st_shndx"] == i}
    assert starts == {0, 900, 972}
    tables = []
    for begin, count in [(0, 225), (900, 18), (972, 27)]:
        labels = []
        for off in range(0, 4*count, 4):
            k, s, add = obj.relocs[i][begin+off]
            assert k == 2 and s["st_shndx"] == section
            labels.append(s["st_value"] + add - off)
        tables.append(labels)

    def read(q, n):
        k, s, add = rel[field(q)]
        assert k == 2
        j, offset, _ = obj.referent(s, add+4)
        return obj.bytes(j)[offset:offset+n]

    def callee(q):
        k, s, add = rel[field(q)]
        assert k in (4, 9) and add == -4
        return s.name or obj.sections[s["st_shndx"]].name.removeprefix(".text.")

    error, = {callee(q) for q in ops.values() if q.mnemonic == "call" and "6custom" in callee(q)}
    result = inspect(code, 0, tables, read, error, callee)
    edge = result["unknown"]["edge"]
    assert "IgnoredAny" in edge
    wanted = {result["calls"][r["reader"]] for r in result["keys"] if r["reader"] is not None} | {edge}
    helpers = {f[0]: f for f in obj.funcs if f[0] in wanted}
    for other in sorted(path.parent.glob("alt_state_decode_bin-*.alt_state_decode-*.rcgu.o.rcgu.o")):
        if helpers.keys() == wanted:
            break
        data = other.read_bytes()
        if any(sym.encode() in data for sym in wanted - helpers.keys()):
            helpers.update((f[0], f) for f in state.Obj(other).funcs if f[0] in wanted)
    assert helpers.keys() == wanted and len(wanted) == 20
    eh, = [n for n, s in enumerate(obj.sections) if s.name == ".eh_frame"]
    loc, = [x for x, (k, s, d) in obj.relocs[eh].items() if k == 2 and s["st_shndx"] == section and d == 0]
    raw = obj.bytes(eh)
    assert struct.unpack_from("<I", raw, loc+4)[0] == len(code) and raw[loc+8] == 4
    end = loc-4 + struct.unpack_from("<I", raw, loc-8)[0]
    result.update(symbol=name, size=len(code), sha256=sha(code), cfi=raw[loc+13:end].hex(),
                  relocation_counts=dict(Counter(k for _, k, _, _ in fields)))
    return code, result, helpers


def signature(r):
    return ([(q["key"], q["guard"]) for q in r["keys"]],
            partitions(r["marker"]), partitions(r["nested"]))


def rejected(fn):
    try:
        fn()
    except (AssertionError, KeyError):
        return
    raise AssertionError("control was accepted")


def compare_helper(t, addr, fn):
    _, code, fields, _, _ = fn
    native = t.read(addr, t.fde[addr]-addr)
    assert all(k in (2, 4, 9) for _, k, _, _ in fields)
    masked = {x+j for x, *_ in fields for j in range(4)}
    match = len(native) == len(code) and all(x == y or j in masked
                                             for j, (x, y) in enumerate(zip(native, code)))
    row = dict(compiled=len(code), target=len(native), compiled_sha256=sha(code),
               target_sha256=sha(native), masked_equal=match)
    if match:
        row["raw_equal"] = sum(x == y for x, y in zip(code, native))
        row["fields"] = [[x, k, add] for x, k, _, add in fields]
        row["unmasked"] = len(code)-len(masked)
    return row


def target(t, case, built, helpers):
    a, size, parent, site, end, table, error, unknown = case
    assert t.fde[parent] == end and t.fde[a] == a+size and t.read(a+size, 1) == b"\xcc"
    op = instructions(t.read(parent, end-parent), parent)[site]
    assert op.bytes[0] == 232 and destination(op) == a
    hdr = t.sec[".eh_frame_hdr"][0]
    start, fde = struct.unpack("<ii", t.read(hdr+12+8*t.starts.index(a), 8))
    fde += hdr
    raw = t.read(fde, 4+int.from_bytes(t.read(fde, 4), "little"))
    assert start+hdr == a == fde+8+struct.unpack_from("<i", raw, 8)[0]
    assert struct.unpack_from("<I", raw, 12)[0] == size and raw[16] == 4
    code = t.read(a, size)
    for shift in (-1, 1):
        assert a+shift not in t.fde and t.read(a+shift, size) != code
    assert len(code) != built["size"] and raw[21:].hex() != built["cfi"]
    ops = instructions(code, a)
    refs = {destination(q) for q in ops.values() if q.mnemonic == "lea" and "rip" in q.op_str}
    assert {table-972, table-72, table} <= refs and destination(ops[a+252]) == table
    tables = [[va+x for x in struct.unpack(f"<{n}i", t.read(va, n*4))]
              for va, n in [(table-972, 225), (table-72, 18), (table, 27)]]

    def check(body, jumps, read):
        r = inspect(body, a, jumps, read, error, destination)
        assert signature(r) == signature(built) and r["unknown"]["edge"] == unknown
        return r

    def read(q, n):
        return t.read(destination(q), n)

    r = check(code, tables, read)
    wrong = tables[-1].copy()
    wrong[24], wrong[25] = wrong[25], wrong[24]
    rejected(lambda: check(code, tables[:2]+[wrong], read))
    rejected(lambda: check(code, tables[:2]+[tables[-1][:-1]], read))
    rejected(lambda: check(code, tables, lambda q, n: b"bad" if read(q, n) == b"gms" else read(q, n)))
    corrupt = bytearray(code)
    corrupt[r["keys"][0]["jump"]+1] ^= 1
    rejected(lambda: check(bytes(corrupt), tables, read))
    bindings = {built["unknown"]["edge"]: unknown}
    for x, y in zip(built["keys"], r["keys"]):
        if x["reader"] is not None:
            symbol = built["calls"][x["reader"]]
            addr = r["calls"][y["reader"]]
            assert bindings.setdefault(symbol, addr) == addr
    assert len(bindings) == len(set(bindings.values())) == len(helpers)
    comparisons = {hex(addr): compare_helper(t, addr, helpers[sym]) for sym, addr in bindings.items()}
    assert comparisons[hex(unknown)]["masked_equal"]
    assert {addr for addr, c in comparisons.items() if not c["masked_equal"]} == (
        {"0x1b9b820"} if case == CASES[0] else set())
    assert all(addr in t.fde or addr == 0x63f0a50 or 0x64df000 <= addr < 0x64e3000
               for addr in r["calls"].values())
    # One of several equal-size map readers. Follow the map visitor relocation
    # independently of instruction order in the outer CStaking function.
    proposal = next(x for x in built["keys"] if x["key"] == "proposals")
    name = built["calls"][proposal["reader"]]
    assert "6Hash32" in name and "8Proposal" in name
    addr = bindings[name]
    _, b, fields, _, _ = helpers[name]
    x, k, sym, add = next(f for f in fields if f[0] == 310)
    assert (k, add) == (4, -4) and "9visit_map" in sym.name
    assert comparisons[hex(addr)]["masked_equal"]
    call = instructions(t.read(addr, t.fde[addr]-addr), addr)[addr+x-1]
    dst = destination(call)
    assert call.bytes[0] == b[x-1] == 232 and dst in t.fde
    assert dst == (0x27cb1b0 if case == CASES[0] else 0x3764c00)
    r.update(start=a, end=a+size, target_body_sha256=sha(code), caller=parent, site=site,
             table=table, fde=fde, cfi=raw[21:].hex(), lsda=fde+17+struct.unpack_from("<i", raw, 17)[0],
             proposal_map=dict(reader=addr, site=call.address, visitor=dst), helpers=comparisons)
    return r


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs=3, type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    t = state.Target()
    code, built, helpers = compiled(args.builds[0])
    b2, r2, h2 = compiled(args.builds[1])
    assert (code, built) == (b2, r2)
    control, before, _ = compiled(args.builds[2])
    assert sum("dying_next" in s for s in before["calls"].values()) == 3
    assert sum("dying_next" in s for s in built["calls"].values()) == 9
    assert (len(code), len(control)) == (21676, 20824)
    assert signature(before) == signature(built)
    records = [target(t, case, built, helpers) for case in CASES]
    assert records == [target(t, case, r2, h2) for case in CASES]
    result = dict(target_sha256=state.SHA, records=records, compiled=built,
                  control=dict(size=len(control), sha256=sha(control), calls=len(before["calls"])))
    print("Linux x86-64 node #115", state.SHA)
    for r in records:
        print(hex(r["start"]), r["end"]-r["start"], "vs", len(code), "calls", len(r["calls"]),
              "vs", len(built["calls"]), "helpers matching outside fields",
              sum(c["masked_equal"] for c in r["helpers"].values()), "of", len(r["helpers"]))
    print("Two builds agree. Control", len(control), "bytes. Both visitors unmatched.")
    print("26 guards and keys, 17 missing fields, 1 fallback, 225 and 18 slot partitions checked.")
    print("Swapped and short tables, altered key and inverted guard rejected.")
    for filename, data in [("census.json", (json.dumps(result, separators=(",", ":"), sort_keys=True)+"\n").encode()), ("bodies.bin", code)]:
        if args.write:
            (HERE/filename).write_bytes(data)
        assert data == (HERE/filename).read_bytes()
        print(filename, sha(data))
