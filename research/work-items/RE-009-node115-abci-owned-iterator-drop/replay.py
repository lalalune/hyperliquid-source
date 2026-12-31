"""Five caller-bound rust-core drops from the node #115 ABCI inventory."""
from pathlib import Path
import json
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
BASE = HERE.parent
sys.path.insert(0, str(BASE / "RE-009-node115-abci-action-envelope"))
sys.path.insert(0, "tools")
import byte_progress

# bad2042874 made require() accept only an exact bool and str; keep the values used here.
_require = byte_progress.require
byte_progress.require = lambda ok, message: _require(bool(ok), str(message))
from measure import Target, compare, refs, require, sha, stable_symbols, uw

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# start, caller, call site, tree drop, slice drop, their callees, row bytes
OLD = [0x2443690, 0x24829f0, 0x24fc670]
NEW = [0x51e32b0, 0x52505f0, 0x585c6e0]
TARGETS = [(0x2931280, 0x28ac490, 0x28ace79, 0x2484180, 0x24b0c20, 0x2436470, 0x24afb70, OLD, 80),
           (0x2931790, 0x28aced0, 0x28ad8b9, 0x2483f20, 0x24b2000, 0x2436790, 0x24b1830, OLD, 80),
           (0x2931d00, 0x28ad910, 0x28ae20a, 0x2480960, 0x24b2fa0, 0x2436f10, 0x24b26a0, None, 96),
           (0x53dab20, 0x5376540, 0x5376f29, 0x5252bc0, 0x57ddf80, 0x51c0b00, 0x57dd040, NEW, 80),
           (0x53db030, 0x5376f80, 0x5377969, 0x52546f0, 0x57df480, 0x51c0e20, 0x57dec00, NEW, 80)]
FREE, RESUME, PANIC = 0x64df4a0, 0x63f0a50, 0x64df4c0


def build(opt, tests=False):
    deps = Path(sys.argv[1])
    jem, = deps.glob("libtikv_jemallocator-*.rlib")
    cmd = ["rustc", "+1.95.0", "--edition=2021", "--crate-name=app", "-Coverflow-checks=yes",
           f"-Copt-level={opt}", "-Ccodegen-units=8", "-Cllvm-args=-threads=1",
           "-L", f"dependency={deps}", "--extern", f"tikv_jemallocator={jem}", "main.rs"]
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        root = Path(tmp)
        (root/"main.rs").write_bytes((HERE/"main.rs").read_bytes())
        subprocess.run([*cmd, "-Clto=thin", "--emit=obj"], cwd=root, check=True)
        if tests:
            subprocess.run([*cmd, "--test", "-o", "tests"], cwd=root, check=True)
            subprocess.run(["./tests", "--test-threads=1"], cwd=root, check=True, stdout=subprocess.PIPE)
        entries, helpers = [], {}
        for p in sorted(root.glob("app.app.*.o")):
            obj = uw.Object(p.read_bytes())
            for names, sec, start, size in obj.functions():
                for name in names:
                    if "Owned" in name or "drop_in_place" in name or "IntoIter" in name:
                        code = obj.body(sec, start, size)[0]
                        fields = [(i-start, kind, obj.symbol(sym), add)
                                  for i, (kind, sym, add) in sorted(obj.relocations(sec).items())
                                  if start <= i < start+size]
                        helpers[name] = code, fields
                        if "Owned" in name:
                            entries.append((code, fields, name, obj.frame(sec, start)))
        entries.sort(key=lambda e: "h8_" in e[2])
        require(len(entries) == 2, [e[2] for e in entries])
        return dict(zip((80, 96), entries, strict=True)), helpers


def rows(fields):
    return [dict(offset=k, width=4, kind=kind, addend=add) for k, kind, _, add in fields]


def verify(t, image, build_result, spec):
    entries, helpers = build_result
    va, caller, pc, tree, row, tree_tail, row_tail, inner, width = spec
    code, fields, symbol, frame = entries[width]
    target = t.body(va)
    reloc = rows(fields)
    stats = compare(code, target, reloc)
    require(len(code) == len(target) == 242 and stats["relocation_qualified"], stats)
    unwind = image.frame(va)
    # The last FDE of an object is padded to eight bytes with DW_CFA_nop.
    pad = len(frame["cfa"]) - len(unwind["cfa"])
    require(pad in (0, 4) and frame["cfa"][len(unwind["cfa"]):] == bytes(pad), "cfa padding")
    frame = dict(frame, cfa=frame["cfa"][:len(unwind["cfa"])], cfa_padding=pad)
    require(uw.differences(frame, unwind) == ["personality"] and len(frame["sites"]) == 5,
            "unwind")
    parent = refs(t, caller, t.body(caller))
    sites = [(op.address, dest) for op, dest in parent.values()]
    require((pc, va) in sites and sorted(d for _, d in sites if d in (tree, row)) ==
            sorted([row, row, tree, row]), "caller and independent helper links")
    expected = [tree, row, row, FREE, row, FREE, RESUME, PANIC]
    edges = refs(t, va, target)
    require(set(edges) == {k for k, *_ in fields}, "operand coverage")
    require(t.relative[FREE] == 0x635de30 and t.relative[PANIC] == 0x1680cab, "GOT")
    roles = ["map..IntoIter", "drop_in_place", "drop_in_place", "_rjem_sdallocx",
             "drop_in_place", "_rjem_sdallocx", "_Unwind_Resume", "panic_in_cleanup"]
    mask, bindings, placed = set(), {}, bytearray(code)
    for (k, kind, name, add), dest, role in zip(fields, expected, roles, strict=True):
        op, actual = edges[k]
        require(actual == dest and add == -4 and kind == (9 if dest in (FREE, PANIC) else 4)
                and role in name and code[k:k+4] == bytes(4), "relocation")
        require(bindings.setdefault(dest, name) == name, "symbol reuse")
        struct.pack_into("<i", placed, k, dest+add-va-k)
        mask.update(range(k, k+4))
        bad = bytearray(target)
        bad[k] ^= 1
        require(compare(code, bad, reloc)["relocation_qualified"] and
                refs(t, va, bad)[k][1] != dest, "redirect")
    require(target == placed and len(set(bindings.values())) == len(bindings), "placement")
    for i in set(range(len(target))) - mask:
        bad = bytearray(target)
        bad[i] ^= 1
        require(not compare(code, bad, reloc)["relocation_qualified"], "corruption")
    detail = {}
    if inner:
        pop, tree_drop, ring_drop = inner
        out = [(tree, [pop, FREE, tree_drop, pop, ring_drop, FREE, tree_tail, RESUME, PANIC]),
               (row, [FREE, tree_drop, ring_drop, FREE, row_tail, RESUME, PANIC])]
    else:
        out = [(tree, [0x2442070, 0x24822a0, 0x2442070, 0x24fd330, FREE, FREE, tree_tail, RESUME, PANIC]),
               (row, [FREE, 0x24822a0, 0x24fd330, FREE, row_tail, RESUME, PANIC])]
    for addr, outgoing in out:
        native = t.body(addr)
        require([d for _, d in refs(t, addr, native).values()] == outgoing, "helper binding")
        src, sub = helpers[bindings[addr]]
        item = dict(start=hex(addr), calls=outgoing, target_sha256=sha(native),
                    target_length=len(native), source_length=len(src), source_sha256=sha(src))
        if len(src) == len(native):
            item.update(comparison=compare(src, native, rows(sub)), fields=sub)
        detail[hex(addr)] = item
    print(hex(va), hex(t.fdes[va]["fde"]), "caller", hex(pc), "raw", stats["raw_equal_bytes"],
          "fixed", stats["non_relocation_bytes"], "placed", len(code), "unwind gap personality")
    print("helper source/target", [(v["source_length"],v["target_length"]) for v in detail.values()])
    return dict(start=va, end=va+242, fde=hex(t.fdes[va]["fde"]),
                source_offset=0 if width == 80 else 242,
                row_bytes=width, symbol=symbol, source_body_sha256=sha(code), target_body_sha256=sha(target),
                caller=caller, caller_site=pc, caller_sha256=sha(t.body(caller)),
                comparison=stats, relocations=reloc, symbols=fields, destinations=expected,
                helpers=detail, object_frame=frame, target_frame=unwind)


def main():
    t = Target()
    require(sha(t.data) == SHA, "target")
    print("node #115", SHA)
    first = build(2, True)
    require(first == build(2), "repeat")
    entries, _ = first
    peers = [a for a, f in t.fdes.items() if f["end"]-a == 242]
    hits = {}
    for width, (code, fields, *_) in entries.items():
        hits[width] = [a for a in peers if compare(code, t.body(a), rows(fields))["relocation_qualified"]]
    print(len(peers), "peers, hits", {w: [hex(a) for a in h] for w, h in hits.items()})
    require(hits == {w: [x[0] for x in TARGETS if x[-1] == w] for w in entries}, "census")
    image = uw.Image(t.data)
    records = [verify(t, image, first, spec) for spec in TARGETS]
    alt = build(3)[0][80][0]
    require(len(alt) != 242, "opt 3 control")
    print("opt 3", len(alt), sha(alt))
    lock = BASE/"RE-010-node115-l1-shared-hash-byte-matches/harness/Cargo.lock"
    doc = dict(target_sha256=SHA, records=records, lock_sha256=sha(lock.read_bytes()),
               peers=len(peers), hits=hits)
    for name, data in [("bodies.bin", b"".join(entries[w][0] for w in (80, 96))),
                       ("census.json", json.dumps(doc, indent=2, default=bytes.hex, sort_keys=True).encode()+b"\n")]:
        path = HERE/name
        if "--write" in sys.argv:
            path.write_bytes(data)
        require(path.read_bytes() == data if name.endswith(".bin") else
                stable_symbols(path.read_bytes()) == stable_symbols(data), name)
    print("PASS two builds, two Rust tests, 1050 byte mutations, 40 redirects")


if __name__ == "__main__":
    main()
