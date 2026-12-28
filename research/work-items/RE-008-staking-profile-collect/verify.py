"""RE-008 #3928. Place the Vec collector and its direct helper tree."""
import argparse
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
prior = HERE.parent / "RE-008-staking-profile-rows"
m = runpy.run_path(str(prior / "verify.py"))
state, shared, sha, tree, v = (m[k] for k in ("state", "shared", "sha", "tree", "v"))
ROOT = 0x22c8870
GOT = {**m["GOT"], 0x64df580: ("_rjem_rallocx", 0x635a790),
       0x64df590: ("_rjem_mallocx", 0x63577f0)}


def frame(t, a, o, sec):
    if a not in (ROOT, 0x2823020):
        return tree["frame"](t, a, o, sec)
    # These two are the last FDEs in their respective input sections.
    hdr = t.sec[".eh_frame_hdr"][0]
    start, delta = struct.unpack("<ii", t.read(hdr + 12 + 8*t.starts.index(a), 8))
    assert hdr + start == a
    fde = hdr + delta
    eh, = [j for j, s in enumerate(o.sections) if s.name == ".eh_frame"]
    pc, = [x for x, (k, sym, d) in o.relocs[eh].items()
           if (k, sym["st_shndx"], d) == (2, sec, 0)]
    raw = o.bytes(eh)[pc-8:]
    assert len(raw) == 4 + struct.unpack_from("<I", raw)[0]
    target = t.read(fde, 4 + struct.unpack("<I", t.read(fde, 4))[0])
    assert len(raw) == len(target)+4 and raw[-4:] == bytes(4)
    assert raw[12:17] == target[12:17] == struct.pack("<IB", t.fde[a]-a, 4 if a == ROOT else 0)
    assert fde + 8 + struct.unpack_from("<i", target, 8)[0] == a
    cie = fde + 4 - struct.unpack_from("<I", target, 4)[0]
    assert cie == (0x103d604 if a == ROOT else 0xca6ed8)
    table = b""
    lsda = None
    if a == ROOT:
        k, sym, add = o.relocs[eh][pc+9]
        assert k == 2 and sym["st_value"] + add == 0 and not o.relocs.get(sym["st_shndx"])
        table = o.bytes(sym["st_shndx"])
        lsda = fde + 17 + struct.unpack_from("<i", target, 17)[0]
        assert table and table == t.read(lsda, len(table))
    at = 17 + target[16]
    assert raw[at:] == target[at:] + bytes(4)
    return dict(fde=hex(fde), cie=hex(cie), source_fde=raw.hex(), target_fde=target.hex(),
                extra_nops=4, lsda=hex(lsda) if lsda else None, table=table.hex())


def run(t, folder):
    objects = [state.Obj(p) for p in sorted(folder.glob("main.main.*.rcgu.o"))]
    funcs = {}
    for o in objects:
        for fn in o.funcs:
            funcs.setdefault(fn[0], []).append((o, fn))
    (obj, root), = [item for n, group in funcs.items() if "14spec_from_iter" in n for item in group]
    old = json.loads((prior/"records.json").read_text(encoding="utf-8"))["bodies"]
    call, = [r for r in old["0x23a6840"]["fields"] if r["destination"] == hex(ROOT)]
    pc = 0x23a6840 + call["offset"] - 1
    q = shared["instructions"](t, 0x23a6840)[pc]
    assert pc == 0x23a6856 and q.bytes.hex() == call["instruction"] and v.destination(q) == ROOT
    assert call["symbol"] == old[hex(ROOT)]["definitions"][0][2]
    assert call["symbol"].endswith("9from_iterBZ_")
    assert root[0].startswith(call["symbol"][:-3] + "C") and "17CValidatorProfile" in root[0]
    result = {}

    def visit(a, o, f):
        name, code, fields, sec, pos = f
        assert not pos and a in t.fde and 0x1400000 <= a < 0x2feb3b0 and hex(a) not in result
        assert len(code) == t.fde[a]-a and len(o.bytes(sec)) == len(code)
        native = t.read(a, len(code))
        row = shared["helper"](t, a, f)
        assert row["qualified"]
        ops = {q.address: q for q in tree["prior"]["base"]["MD"].disasm(native, a)}
        assert sum(q.size for q in ops.values()) == len(code)
        refs = {v.field(q)-a: q for q in ops.values() if "rip" in q.op_str or
                (q.bytes[0] in (232, 233) and not a <= v.destination(q) < t.fde[a])}
        assert sorted(refs) == [x for x, *_ in fields]
        row.update(source=code.hex(), symbol=name, unwind=frame(t, a, o, sec),
                   register_calls=m["register_calls"](ops),
                   raw_equal=sum(x == y for x, y in zip(code, native)))
        result[hex(a)] = row
        placed = bytearray(code)
        for r, (x, kind, s, d) in zip(row["fields"], fields, strict=True):
            dest = v.destination(refs[x])
            assert d == -4 and not any(placed[x:x+4])
            struct.pack_into("<i", placed, x, dest-a-x-4)
            r.update(instruction=refs[x].bytes.hex(), destination=hex(dest), symbol=s.name)
            if kind == 4:
                if s.name == "_Unwind_Resume":
                    assert dest == 0x63f0a50
                else:
                    (child, fn), = [(u, g) for u, g in funcs[s.name]
                                    if not isinstance(s["st_shndx"], int) or
                                    (o is u and s["st_shndx"] == g[3])]
                    visit(dest, child, fn)
            elif dest in m["IMPORTS"]:
                assert kind == 9 and s.name == m["IMPORTS"][dest]
            else:
                token, pointer = GOT[dest]
                assert kind == 9 and token in s.name and t.rel[dest] == pointer
                r.update(pointee=hex(pointer))
        assert placed == native
        matches = m["visitors"].matches
        for bad in (native[:-1], t.read(a+1, len(code)), bytes([native[0]^1])+native[1:]):
            assert not matches(code, bad, row["fields"])
        for x, *_ in fields:
            placed[x] ^= 1
            assert placed != native and matches(code, placed, row["fields"])
            placed[x] ^= 1

    visit(ROOT, obj, root)
    assert set(result) == {"0x22c8870", "0x231e050", "0x231dc90", "0x2823020", "0x23018e0"}
    return dict(target_sha256=state.SHA, caller=hex(pc), bodies=result)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    parser = argparse.ArgumentParser()
    parser.add_argument("dirs", type=Path, nargs=2)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    left, right = args.dirs
    assert left.resolve() != right.resolve()
    t = state.Target()
    m["imports"]()
    runpy.run_path(str(prior / "check_rows.py"))["unwind_import"](t)
    data = run(t, left)
    assert data == run(t, right)
    blob = (json.dumps(data, sort_keys=True, separators=(",", ":"))+"\n").encode()
    path = HERE / "records.json"
    if args.write:
        path.write_bytes(blob)
    assert path.read_bytes() == blob
    print("#115", state.SHA, "records.json", sha(blob))
    for a, r in data["bodies"].items():
        u = r["unwind"]
        print(a, r["length"], r["raw_equal"], len(r["fields"]), u["fde"], u["lsda"],
              "extra FDE nops", u.get("extra_nops", 0))
