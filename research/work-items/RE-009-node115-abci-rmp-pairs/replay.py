"""Recover two one-field ABCI MessagePack serializers from relocatable Rust objects."""
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
BASE = Path("research/work-items").resolve()
sys.path.insert(0, str(BASE / "RE-009-node115-abci-action-envelope"))
sys.path.insert(0, "tools")
import byte_progress

# bad2042874 made require() accept only an exact bool and str; keep the values used here.
_require = byte_progress.require
byte_progress.require = lambda ok, message: _require(bool(ok), str(message))
from measure import Target, compare, refs, require, sha, stable_symbols, uw

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CASES = [
    (0x25d9000, 709, "TimeTable", b"ntt", 0x5f17c5, 0x224bd60, 0x282e3a0, b"tem"),
    (0x25d9350, 712, "StakingLinks", b"user_to_staking_link2", 0x5f17c8, 0x22120d0,
     0x2ce8750, b"staking_link_tracker"),
]
WRITE, GROW, RESERVE = 0x25e8750, 0x231dc90, 0x231e050


def build(variant):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        d = Path(tmp)
        for name in ("iter.rs", "model.rs", "main.rs"):
            src = (HERE/name).read_text(encoding="utf-8")
            if variant == "map":
                src = src.replace("collect_seq", "collect_map")
            if variant == "isolated":
                src = src.replace("let _ = black_box(m2::w(&String::new()));", "")
            (d/name).write_text(src, encoding="utf-8")
        subprocess.run(["bash", HERE/"build.sh", *sys.argv[1:3], variant],
                       cwd=d, check=True, stdout=subprocess.PIPE)
        result = {}
        for path in sorted(d.glob("out.out.*.rcgu.o")):
            obj = uw.Object(path.read_bytes())
            for names, sec, off, size in obj.functions():
                name = names[0]
                if not any(s in name for s in ("TimeTable", "StakingLinks", "write_str",
                                               "collect_seq", "collect_map", "finish_grow",
                                               "do_reserve_and_handle")):
                    continue
                body = obj.body(sec, off, size)[0]
                fields = []
                for at, (kind, idx, add) in sorted(obj.relocations(sec).items()):
                    if off <= at < off+size:
                        literal = None
                        if kind == 2:
                            _, _, i, pos, _ = obj.syms[idx]
                            literal = obj.section(i)[pos:]
                        fields.append((at-off, kind, obj.symbol(idx), add, literal))
                result[name] = body, fields, obj.frame(sec, off)
        return result


def rows(fields):
    return [dict(offset=k, width=4, kind=kind, addend=a) for k, kind, _, a, _ in fields]


def outer(model, label):
    (entry,) = [v for name, v in model.items() if label in name and "9serialize" in name
                and "14FallibleWriterEEC" in name]
    return entry


def check(t, model, case, offset):
    va, size, label, key, addr, child, parent, owner = case
    code, fields, frame = outer(model, label)
    target = t.body(va)
    rel = rows(fields)
    cmp = compare(code, target, rel)
    require(len(code) == len(target) == size and cmp["relocation_qualified"], cmp)
    callers = refs(t, parent, t.body(parent))
    call, dest = callers[0x3d]
    require(call.mnemonic == "jmp" and dest == va and callers[0x24][1] == WRITE
            and t.read(callers[0x14][1], len(owner)) == owner, "field parent")
    require(list(refs(t, child, t.body(child)).values())[0][1] == 0x25e7940, "array writer")
    require(t.read(0x25e795f, 5) == bytes.fromhex("bd90000000"), "array marker")
    native = uw.Image(t.data).frame(va)
    require(not uw.differences(frame, native) and native["lsda"] is None, "unwind")
    edges = refs(t, va, target)
    require(set(edges) == {k for k, *_ in fields}, "external edge coverage")
    links, used, placed = [], set(), bytearray(code)
    helpers = {}
    expected = [(addr, ".rodata"), (WRITE, "write_str"), (child, "collect_seq"),
                (GROW, "finish_grow"), (RESERVE, "do_reserve_and_handle")]
    for field, (dest, token) in zip(fields, expected+expected[-2:], strict=True):
        k, kind, symbol, add, literal = field
        op, found = edges[k]
        require(found == dest and add == -4 and code[k:k+4] == bytes(4) and token in symbol, symbol)
        if dest == addr:
            require(kind == 2 and op.mnemonic == "lea" and literal == key
                    and t.read(addr, len(key)) == key, "key")
        else:
            require(kind == 4 and op.mnemonic == "call", "call")
            if dest not in helpers:
                source, subfields, _ = model[symbol]
                sub = t.body(dest)
                summary = dict(source_length=len(source), target_length=len(sub),
                               source_sha256=sha(source), target_sha256=sha(sub))
                if len(source) == len(sub):
                    summary["comparison"] = compare(source, sub, rows(subfields))
                    require(summary["comparison"]["relocation_qualified"], token)
                helpers[dest] = summary
        links.append(dict(pc=hex(op.address), symbol=symbol, destination=hex(dest)))
        struct.pack_into("<i", placed, k, dest+add-va-k)
        used.update(range(k, k+4))
        bad = bytearray(target)
        bad[k] ^= 1
        require(compare(code, bad, rel)["relocation_qualified"] and
                refs(t, va, bad)[k][1] != dest, "changed destination")
    require(placed == target and len(used) == 28, "placement")
    for k in set(range(size))-used:
        bad = bytearray(target)
        bad[k] ^= 1
        require(not compare(code, bad, rel)["relocation_qualified"], "mutation")
    peers = [v for v, f in t.fdes.items() if f["end"]-v == size]
    hits = [v for v in peers if compare(code, t.body(v), rel)["relocation_qualified"]]
    require(hits == [va], hits)
    print(hex(va), key.decode(), size, "raw", cmp["raw_equal_bytes"], "outside",
          cmp["non_relocation_bytes"], "placed", size, "fields", len(fields), "unique of", len(peers))
    print("parent", hex(call.address), "frame equal, helper lengths source/target",
          [(hex(v), h["source_length"], h["target_length"]) for v, h in helpers.items()])
    return dict(start=va, end=va+size, fde=hex(t.fdes[va]["fde"]), key=key.decode(),
                parent=hex(parent), parent_key=owner.decode(), site=hex(call.address),
                target_body_sha256=sha(target), source_body_sha256=sha(code), source_offset=offset,
                comparison=cmp, relocations=rel, bindings=links, unwind=native, object_frame=frame,
                helpers={hex(v):h for v,h in helpers.items()}, peers=len(peers), hits=hits)


def main():
    t = Target()
    require(sha(t.data) == SHA, "target")
    print("node #115", SHA)
    model = build("test")
    data, records = b"", []
    for case in CASES:
        records.append(check(t, model, case, len(data)))
        data += outer(model, case[2])[0]
    require(model == build("repeat"), "build drift")
    for variant in ("map", "isolated"):
        alt = build(variant)
        for case in CASES:
            code, fields, _ = outer(alt, case[2])
            if variant == "map":
                require(code == outer(model, case[2])[0] and "collect_map" in fields[2][2],
                        "map control")
            else:
                require(len(code) != case[1], "writer promotion control")
            print(variant, case[2], len(code), sha(code))
    doc = dict(target_sha256=SHA, records=records, locks={
        n:sha((BASE/n/"harness/Cargo.lock").read_bytes()) for n in
        ("RE-001-node115-state-json-readers","RE-010-node115-l1-shared-hash-byte-matches")})
    for name, content in [("bodies.bin", data),
                          ("census.json", json.dumps(doc, indent=2, default=bytes.hex).encode()+b"\n")]:
        p = HERE/name
        if "--write" in sys.argv:
            p.write_bytes(content)
        require(p.read_bytes() == content if name.endswith(".bin") else
                stable_symbols(p.read_bytes()) == stable_symbols(content), name)
    print("PASS repeat build, two model tests, 1365 mutations, 14 redirects")


if __name__ == "__main__":
    main()
