"""RE-008 #3928. Compare two buffered CValidatorProfile readers without execution."""
import argparse
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
prior = runpy.run_path("research/work-items/RE-008-staking-cstaking-bytes/verify.py")
state, visitors, sha = (prior[k] for k in ("state", "visitors", "sha"))
instructions = prior["writers"].tracker.instructions
CASES = {
    "serde_json": (0x2012290, 6327, 0x2122870, [0x21228a3, 0x2122905],
                   0x21d5080, 0x1ffd130, 0x21224d0, 0x200df20),
    "rmp_serde": (0x20ac350, 7689, 0x21263b0, [0x21263f0, 0x212645b],
                  0x21d4f80, 0x1ff1fc0, 0x211f110, 0x200e0c0),
}
LITERALS = {
    0x5e6dd4: b"node_ip", 0x45a108: b"name", 0x5e546b: b"description",
    0x5e6ddb: b"delegations_disabled", 0x5e6def: b"commission_bps", 0x5e6dfd: b"signer",
    0x5e9040: b"MapAccess::next_value called before next_key",
    0x4325c4: b"\x0fmissing field `\xc0\x01`\0", 0x43351a: b"\x11duplicate field `\xc0\x01`\0",
}


def load(root):
    folder = root / "x86_64-unknown-linux-gnu/release/deps"
    objects = []
    for path in sorted(folder.glob("alt_state_decode_bin-*.rcgu.o")):
        with path.open("rb") as f:
            if f.read(4) == b"\x7fELF":
                objects.append(state.Obj(path))
    funcs = {f[0]: (o, f) for o in objects for f in o.funcs}
    defs = {s.name: (o, s) for o in objects for s in o.st.iter_symbols()
            if s.name and isinstance(s["st_shndx"], int)}
    chosen = {}
    for codec in CASES:
        tags = ("19ContentDeserializer", codec, "18deserialize_struct", "17CValidatorProfile")
        chosen[codec], = [(o, f) for o in objects for f in o.funcs if all(s in f[0] for s in tags)]
    return chosen, funcs, defs


def helper(t, va, fn):
    _, code, fields, _, _ = fn
    target = t.read(va, t.fde[va] - va)
    mask = [dict(offset=x, width=4, kind=k, addend=d) for x, k, _, d in fields]
    ok = visitors.matches(code, target, mask)
    return dict(length=len(code), target_length=len(target), source_sha256=sha(code),
                target_sha256=sha(target), fields=mask, qualified=ok)


def datum(t, o, sym, add, dst, section, start, funcs, defs):
    if not isinstance(sym["st_shndx"], int):
        o, sym = defs[sym.name]
    j, pos, _ = o.referent(sym, add+4)
    data = o.bytes(j)
    if dst in LITERALS:
        text = LITERALS[dst]
        assert data[pos:pos+len(text)] == text == t.read(dst, len(text))
        return dict(literal=text.hex())
    if dst < 0x1000000:
        assert len(data) == 156 and pos in (0, 60, 128)
        end = {0: 60, 60: 128, 128: 156}[pos]
        labels = []
        for y in range(pos, end, 4):
            k, ref, d = o.relocs[j][y]
            pc = ref["st_value"] + d - (y-pos)
            assert k == 2 and ref["st_shndx"] == section
            assert start+pc == dst+struct.unpack("<i", t.read(dst+y-pos, 4))[0]
            assert 0 <= pc < t.fde[start]-start
            labels.append(pc)
        return dict(target_offsets=labels)
    assert pos == 0 and data == t.read(dst, len(data))
    (off, (kind, ref, d)), = o.relocs[j].items()
    assert kind == 1 and (off == 0 or d == 0), (hex(dst), d)
    va = t.rel[dst+off]
    result = dict(raw=data.hex(), pointer=hex(va))
    if off == 24:
        assert len(data) == 32 and "8Expected3fmt" in ref.name
        result.update(method=ref.name)
        if va < 0x2feb3b0:
            _, fn = funcs[ref.name]
            result.update(comparison=helper(t, va, fn))
            assert result["comparison"]["qualified"]
            text = {0x26a16a0: b"a boolean", 0x27730f0: b"field identifier",
                    0x27732b0: b"struct CValidatorProfile"}[va]
            (x, _, _, _), = fn[2]
            addr = visitors.rel(t, va+x)
            assert text == t.read(addr, len(text))
            result.update(text=text.decode(), literal_va=hex(addr))
        else:
            assert va in (0x5c4f180, 0x5c4ef80)
    else:
        assert off == 0 and len(data) in (16, 24)
        i, begin, _ = o.referent(ref, d)
        size, = struct.unpack_from("<Q", data, 8)
        text = o.bytes(i)[begin:begin+size]
        assert text == t.read(va, size)
        if len(data) == 16:
            assert text == b"struct CValidatorProfile with 6 elements"
        else:
            assert text.endswith(b"/serde/src/private/de.rs")
            result.update(location=list(struct.unpack_from("<II", data, 16)))
        result.update(text=text.decode())
    return result


def compare(t, build, codec, pool):
    chosen, funcs, defs = build
    obj, fn = chosen[codec]
    name, body, fields, sec, pos = fn
    a, n, caller, sites, key, ip, signer, string = CASES[codec]
    assert pos == 0 and t.fde[a] == a+n == a+len(body)
    edges = [i for i in instructions(t, caller).values()
             if i.bytes[0] == 232 and visitors.rel(t, i.address+1) == a]
    assert [i.address for i in edges] == sites
    native = t.read(a, n)
    rows = [dict(offset=x, width=4, kind=k, addend=d) for x, k, _, d in fields]
    match = visitors.matches
    assert len(rows) == 121 and match(body, native, rows)
    hits = sorted(p for p in t.bylen[n] if match(body, t.read(p, n), rows))
    assert hits == {0x2012290: [a, 0x3a5c4e0], 0x20ac350: [a, 0x39cf110, 0x56d4d90]}[a]
    ops = list(instructions(t, a).values())
    assert [i.address+i.size-4-a for i in ops if i.mnemonic == "call" or "rip" in i.op_str] == [
        x for x, *_ in fields]
    counts, bad, _ = state.operand_check(t, obj, fn, a)
    assert not bad
    seen, data, helpers = {}, {}, {}
    placed = bytearray(body)
    for j, ((x, k, s, d), row) in enumerate(zip(fields, rows, strict=True)):
        assert k in (2, 4, 9) and body[x:x+4] == bytes(4)
        assert not match(body, native, rows[:j]+rows[j+1:])
        dst = visitors.rel(t, a+x)
        label = s.name or obj.sections[s["st_shndx"]].name.removeprefix(".text.")
        base = dst-d-4
        assert seen.setdefault(label, base) == base
        struct.pack_into("<i", placed, x, base+d-a-x)
        row.update(symbol=label, destination=hex(dst))
        va = dst
        if k == 9:
            va = t.rel[dst]
            row.update(pointee=hex(va))
        if label in funcs:
            assert va in t.fde and d == -4
            helpers[hex(va)] = helper(t, va, funcs[label][1])
        elif k == 2:
            value = datum(t, obj, s, d, dst, sec, a, funcs, defs)
            assert data.setdefault(hex(dst), value) == value
        elif k == 9:
            assert (label, dst, va) == ("_rjem_sdallocx", 0x64df4a0, 0x635de30)
        else:
            assert (label, dst) == ("_Unwind_Resume", 0x63f0a50)
    assert {int(x, 16) for x, h in helpers.items() if not h["qualified"]} == {string}
    assert set(map(hex, LITERALS)) <= data.keys()
    assert sum(len(v.get("target_offsets", [])) for v in data.values()) == 39
    for va, tag in [(key, "visit_str"), (ip, "6NodeIp"), (signer, "7CSigner")]:
        refs = [r for r in rows if r["destination"] == hex(va)]
        assert len(refs) == 2 and all(tag in r["symbol"] for r in refs)
    invalid = [r for r in rows if "invalid_length" in r["symbol"]]
    assert len(invalid) == 5 and {r["destination"] for r in invalid} == {
        "0x2cf1300" if codec == "serde_json" else "0x17fbb40"}
    assert placed == native and not match(body[:-1], native, rows)
    for delta in (-1, 1):
        assert a+delta not in t.fde and not match(body, t.read(a+delta, n), rows)
    mask = {x+y for x, *_ in fields for y in range(4)}
    assert len(mask) == 4*len(rows)
    for i in range(n):
        placed[i] ^= 1
        assert placed != native
        placed[i] ^= 1
    wrong = placed.copy()
    x = next(r["offset"] for r in rows if r["destination"] == hex(signer))
    struct.pack_into("<i", wrong, x, ip-4-a-x)
    assert wrong != native and match(body, wrong, rows)
    assert not match(body, bytes([native[0]^1])+native[1:], rows)
    record = dict(start=a, end=t.fde[a], caller=hex(caller), caller_end=hex(t.fde[caller]),
                  calls={hex(i.address): bytes(i.bytes).hex() for i in edges}, symbol=name,
                  defaults={hex(i.address): bytes(i.bytes).hex() for i in ops if "0x2710" in i.op_str},
                  target_body_sha256=sha(native), source_body_sha256=sha(body), source_offset=len(pool),
                  placed_sha256=sha(placed), raw_equal=sum(x == y for x, y in zip(native, body)),
                  nonfield=n-len(mask), relocations=rows, operand_counts=counts, data=data,
                  helpers=helpers, candidates=len(t.bylen[n]), hits=list(map(hex, hits)), unwind=prior["unwind"](t, a, obj, sec))
    pool.extend(body)
    return record


def run(t, root):
    build = load(root)
    pool = bytearray()
    return [compare(t, build, codec, pool) for codec in CASES], bytes(pool)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("requires assertions")
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs=3, type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    t = state.Target()
    records, pool = run(t, args.builds[0])
    assert (records, pool) == run(t, args.builds[1])
    controls = load(args.builds[2])[0]
    negative = {key: pair[1][1] for key, pair in controls.items()}
    print("node #115 Linux x86-64", state.SHA)
    print("control", {k: len(b) for k, b in negative.items()})
    assert len(negative["serde_json"]) == 6619 and negative["rmp_serde"] == pool[6327:]
    doc = dict(target_sha256=state.SHA, records=records, control_json=negative["serde_json"].hex())
    for filename, content in [("census.json", (json.dumps(doc, indent=1, sort_keys=True)+"\n").encode()), ("bodies.bin", pool)]:
        if args.write:
            (HERE/filename).write_bytes(content)
        assert (HERE/filename).read_bytes() == content
        print(filename, sha(content))
    for r in records:
        print(hex(r["start"]), "raw", r["raw_equal"], "outside fields", r["nonfield"],
              "placed", r["end"]-r["start"], "helpers", len(r["helpers"])-1, "/", len(r["helpers"]))
    print("Two builds agree. Boundaries, redirection, omitted masks and placed bit flips checked.")
