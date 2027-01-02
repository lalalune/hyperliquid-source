"""Verify the model with local value types against both entry forms and recorded value readers."""
import json
from pathlib import Path
import sys

from census import PACKET, v


def check(first, second):
    t = v.state.Target()
    if not (__debug__ and v.sha(t.raw) == v.SHA):
        raise AssertionError()
    print("node #115", v.SHA)
    frames = {f["start"]: f for f in v.eh_frame_records(t.raw)[1]}
    pattern = "map_rows_bin.map_rows.map_rows.*-cgu.1.rcgu.o.rcgu.o"
    a, = Path(first).glob(pattern)
    b, = Path(second).glob(pattern)
    if not (not a.samefile(b) and a.read_bytes() == b.read_bytes()):
        raise AssertionError()
    print("identical unit 1", v.sha(a.read_bytes()))
    obj = v.state.Obj(a)
    rows = {}
    for slug in ("RE-001-foundation-oracle-scalar", "RE-001-foundation-oracle-seq"):
        doc = json.loads((PACKET.parent / slug / "census.json").read_bytes())
        if not (doc["target_sha256"] == v.SHA):
            raise AssertionError()
        rows.update({r["start"]: r for r in doc["records"]})

    for wave, va, seeds, raw, sha in [
        ("requests", 0x2062270, (0x21e6e40, 0x21e70d0), 3413,
         "7eb2409abe654851af5cd40fad09fbcd5a426151a605fc486ac32e09f8716019"),
        ("operations", 0x2100f20, (0x21e6a90, 0x21ea740), 4517,
         "8f7ed14678cb8df8635f3bc41621ac8de592be1561363d627adb36ed8bcff829"),
    ]:
        dep = PACKET.parent / ("RE-002-node115-deps-wave-" + wave)
        old, = [r for r in json.loads((dep / "census.json").read_bytes())["records"] if r["start"] == va]
        size = t.fde[va] - va
        start = old["source_offset"]
        original = (dep / "bodies.bin").read_bytes()[start:start+size]
        if not (v.sha(original) == old["source_body_sha256"] == sha):
            raise AssertionError()
        fn, = [f for f in obj.funcs if "UnvalidatedReferenceOracleConfigChange" in f[0]
               and "deserialize_struct" in f[0] and f[1] == original]
        target = t.read(va, size)
        if not (v.sha(target) == old["target_body_sha256"]):
            raise AssertionError()
        counts, errors, _ = v.state.operand_check(t, obj, fn, va)
        if not (not errors):
            raise AssertionError()
        fields = [dict(offset=x, width=4, kind=k, addend=d) for x, k, _, d in fn[2]]
        stats = v.compare(fn[1], target, fields)
        if not (stats["relocation_qualified"] and stats["raw_equal_bytes"] == raw):
            raise AssertionError()
        print(old["id"], sha, fn[0], counts, stats)
        v.unwind(obj, fn, t, frames[va])
        for entry in seeds:
            row = rows[entry]
            seed, = [f for f in obj.funcs if v.sha(f[1]) == row["source_body_sha256"]]
            if not ("UnvalidatedReferenceOracleConfigChange" in seed[0]):
                raise AssertionError()
            if not (len(seed[1]) == t.fde[entry]-entry):
                raise AssertionError()
            if not (not v.state.operand_check(t, obj, seed, entry)[1]):
                raise AssertionError()
            if not (v.unwind(obj, seed, t, frames[entry]) == (row["cfi"], row["lsda"])):
                raise AssertionError()
            x, = [x for x, k, s, d in seed[2] if k == 4 and s.name == fn[0]
                  and s["st_shndx"] == fn[3] and s["st_value"] == fn[4] and d == -4]
            call = t.read(entry+x-1, 5)
            if not (call[0] == 0xe8 and entry+x+4+v.i32(call, 1) == va):
                raise AssertionError()
            print(hex(entry), seed[0], hex(entry+x-1), call.hex(), hex(va))


if __name__ == "__main__":
    check(*sys.argv[1:])
