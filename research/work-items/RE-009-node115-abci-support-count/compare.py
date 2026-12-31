"""Static RE-009 #3923 comparison of the second digest support predicate."""
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-live-prior"))
sys.path.insert(0, "tools")
import byte_progress

# bad2042874 made require() accept only an exact bool and str; keep the values used here.
_require = byte_progress.require
byte_progress.require = lambda ok, message: _require(bool(ok), str(message))
from measure import SHA, Target, check_import, compare, extract, refs, require, sha, uw

VA, CALLER, NEXT = 0x2738c80, 0x28a9db0, 0x2387b20
EXPECTED = {135: 0x64dfb50, 177: NEXT, 406: 0x451210, 418: 0x450170,
            501: 0x643b488, 507: 0x64df520}


def constant(obj, symbol, width):
    (idx, pos), = [(idx, pos) for name, _, idx, pos, _ in obj.syms if obj.text(name) == symbol]
    return obj.section(idx)[pos:pos+width]


def data(obj, symbols, t):
    low = constant(obj, symbols[2], 8)
    high = constant(obj, symbols[3], 16)
    require(low == t.read(0x451210, 8) == struct.pack("<II", 0x43300000, 0x45300000)
            and high == t.read(0x450170, 16) == struct.pack("<dd", 2**52, 2**84), "binary64")
    idx, = [i for i in range(len(obj.sh)) if obj.section_name(i) == symbols[4]]
    descriptor = obj.section(idx)
    require(descriptor == t.read(0x643b488, 24) == struct.pack("<QQII", 0, 85, 204, 1),
            "sum Location")
    kind, sym, add = obj.relocations(idx)[0]
    _, _, sec, off, _ = obj.syms[sym]
    path = obj.section(sec)[off+add:off+add+85]
    require(kind == 1 and path == t.read(t.relative[0x643b488], 85)
            and path.endswith(b"/library/core/src/iter/traits/accum.rs"), "sum path")
    return dict(low=low, high=high, descriptor=descriptor, path=path.decode())


def measure(folder, t, image, step_size=502):
    raw, name, body, fields = extract(folder, "4gate17h")
    obj = uw.Object(raw.data)
    frame, = [obj.frame(sec, p) for names, sec, p, size in obj.functions()
              if name in names and size == len(body)]
    target = t.body(VA)
    native = image.frame(VA)
    require(len(body) == len(target) == 511 and not uw.differences(frame, native), "FDE")
    rel, symbols = [r for r, _ in fields], [s for _, s in fields]
    require(rel == [dict(offset=k, width=4, kind=kind, addend=-4)
                    for k, kind in zip(EXPECTED, (9, 4, 2, 2, 2, 9), strict=True)], "RELA")
    require(symbols[0] == "memcmp" and "btree..map..Iter" in symbols[1]
            and "4next17h" in symbols[1] and "panic_const_add_overflow" in symbols[5]
            and t.relative[0x64df520] == 0x1681da0, "call targets")
    values = data(obj, symbols, t)
    stats = compare(body, target, rel)
    require(stats["relocation_qualified"] and refs(t, VA, target) == EXPECTED, "bindings")
    fixed = sorted(set(range(511)) - {k+i for k in EXPECTED for i in range(4)})

    def same(blob):
        return len(blob) == len(body) and all(blob[i] == body[i] for i in fixed)

    peers = [a for a, f in t.fdes.items() if f["end"]-a == 511]
    hits = [a for a in peers if same(t.body(a))]
    require(hits == [0x2738a80, VA, 0x58c0aa0] and not same(target[:-1]) and not same(target+b"\0"), list(map(hex, hits)))
    for k in fixed:
        bad = bytearray(target)
        bad[k] ^= 1
        require(not same(bad), "mutation")
    placed = bytearray(body)
    for k, addr in EXPECTED.items():
        require(body[k:k+4] == bytes(4), "operand")
        struct.pack_into("<i", placed, k, addr-VA-k-4)
        bad = bytearray(target)
        bad[k] ^= 1
        require(same(bad) and refs(t, VA, bad) != EXPECTED, "redirect")
    require(placed == target, "placement")
    parent = t.body(CALLER)
    require([(i.address, i.op_str) for i in t.disassemble(CALLER, parent)
             if i.mnemonic == "call" and i.op_str == hex(VA)] == [(0x28a9f99, hex(VA))],
            "caller")
    _, _, it, _ = extract(folder, symbols[1])
    step = t.body(NEXT)
    require((len(it), len(step)) == (step_size, 534), "iterator")
    row = dict(source_offset=0, start=VA, end=VA+511, caller=CALLER, caller_sha256=sha(parent), call=0x28a9f99,
               target_body_sha256=sha(target), source_symbol=name, source_body_sha256=sha(body),
               comparison=stats, relocations=rel, symbols=symbols, destinations=EXPECTED,
               constants=values, object_frame=frame, target_frame=native,
               iterator=dict(start=NEXT, source_length=len(it), target_length=len(step),
                             source_sha256=sha(it), target_sha256=sha(step)))
    return body, dict(target_sha256=SHA, same_size=len(peers), hits=hits, records=[row])


def joined(folder, t, image, original):
    body, doc = measure(folder, t, image, step_size=534)
    row = doc["records"][0]
    require(body == original and row["destinations"][177] == NEXT, "joined predicate")
    raw, name, step, fields = extract(folder, row["symbols"][1])
    obj = uw.Object(raw.data)
    frame, = [obj.frame(sec, pos) for names, sec, pos, n in obj.functions()
              if name in names and n == 534]
    native = image.frame(NEXT)
    require(uw.differences(frame, native) == ["personality"]
            and frame["personality"] == uw.TARGET_NAMES[int(native["personality"], 16)]
            and frame["sites"] == [(504, 13, 532, 0), (517, 17, 0, 0)], "iterator unwind")
    target = t.body(NEXT)
    expected = {507: 0x642fbc0, 513: 0x64df830, 522: 0x642e318, 528: 0x64df830}
    rel = [r for r, _ in fields]
    require(refs(t, NEXT, target) == expected and t.relative[0x64df830] == 0x1680c10
            and rel == [dict(offset=k, width=4, kind=kind, addend=-4)
                        for k, kind in zip(expected, (2, 9, 2, 9), strict=True)], "step bindings")
    stats = compare(step, target, rel)
    require(stats["relocation_qualified"], "step text")
    placed = bytearray(step)
    for (r, sym), (k, va) in zip(fields, expected.items(), strict=True):
        require(step[k:k+4] == bytes(4), "step operand")
        struct.pack_into("<i", placed, k, va-NEXT-k-4)
        bad = bytearray(target)
        bad[k] ^= 1
        require(refs(t, NEXT, bad) != expected, "step redirect")
        if r["kind"] == 9:
            require(sym.endswith("13unwrap_failed"), "panic callee")
            continue
        idx, = [i for i in range(len(obj.sh)) if obj.section_name(i) == sym]
        desc = obj.section(idx)
        line, col = {507: (534, 47), 522: (161, 36)}[k]
        require(desc == t.read(va, 24) == struct.pack("<QQII", 0, 95, line, col), "navigate")
        kind, symbol, add = obj.relocations(idx)[0]
        _, _, sec, pos, _ = obj.syms[symbol]
        path = obj.section(sec)[pos+add:pos+add+95]
        require(kind == 1 and path == t.read(t.relative[va], 95)
                and path.endswith(b"/alloc/src/collections/btree/navigate.rs"), "step path")
    require(placed == target, "step placement")
    return dict(name=name, source_sha256=sha(step), target_sha256=sha(target), comparison=stats,
                relocations=rel, destinations=expected, object_frame=frame, target_frame=native)


def main():
    t = Target()
    require(sha(t.data) == SHA, "node #115")
    check_import(t)
    im = uw.Image(t.data)
    a, b = map(Path, sys.argv[1:3])
    body, doc = measure(a, t, im)
    require(a.resolve() != b.resolve() and (body, doc) == measure(b, t, im), "repeat")
    step = joined(a/"prune", t, im, body)
    require(step == joined(b/"prune", t, im, body), "step repeat")
    for name, blob in [("bodies.bin", body),
                       ("iterator.json", json.dumps(step, default=bytes.hex, indent=2, sort_keys=True).encode()+b"\n"),
                       ("census.json", json.dumps(doc, default=bytes.hex, indent=2, sort_keys=True).encode()+b"\n")]:
        if sys.argv[3:] == ["--write"]:
            (HERE/name).write_bytes(blob)
        require((HERE/name).read_bytes() == blob, name)
        print(name, sha(blob))
    print("node #115", SHA, "same-length FDEs", doc["same_size"])
    print(hex(VA), "raw", doc["records"][0]["comparison"]["raw_equal_bytes"],
          "fixed 487/487, six fields, unwind equal, iterator 502 vs 534")
    print("joined 0x2738c80 unchanged, 0x2387b20 raw", step["comparison"]["raw_equal_bytes"],
          "fixed 518/518, four fields, two LSDA sites, four redirects rejected")
    print("PASS two builds, each 487 fixed mutations, six redirects and two size controls")


if __name__ == "__main__":
    main()
