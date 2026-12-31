"""RE-009 #3923. Compare the two live record functions and pin each operand."""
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
from measure import Target, check_import, compare, extract, location, refs, require, sha, uw

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# Mode, start, direct caller, prior, insert, watermark, event tag.
CASES = [("l1", 0x27606d0, 0x283ad10, 0x2bafce0, 0x28aeac0, 0x27605d0, 10),
         ("abci", 0x2760bc0, 0x294fdd0, 0x2baff80, 0x28b2f10, 0x27604d0, 11)]
SLOTS = {0x64e6470: 0x3c3a3f0, 0x64e4f18: 0x3c3d240, 0x64e6478: 0x36ca5b0,
         0x64e4ea8: 0x4524e40, 0x64df4a0: 0x635de30, 0x64df4c0: 0x1680cab}
LOC = {0x643b2f0: "hash_signature_tracker.rs:107:28",
       0x643b308: "hash_signature_tracker.rs:123:32"}
TOKENS = ["bridge9predicate", "bridge7recover", "memcmp", "bridge5check", "bridge..Status",
          "boundary5prior", ".data.rel.ro.", "bridge6report", "_rjem_sdallocx",
          "boundary6insert", ".data.rel.ro.", "bridge6report", "boundary7advance",
          "l1_map..L1Map", "_rjem_sdallocx", "_Unwind_Resume", "l1_map..L1Map",
          "_Unwind_Resume", "panic_in_cleanup"]


def descriptor(obj, sym):
    idx, = [i for i in range(len(obj.sh)) if obj.section_name(i) == sym]
    _, length, line, col = struct.unpack("<QQII", obj.section(idx))
    kind, index, add = obj.relocations(idx)[0]
    _, _, sec, pos, _ = obj.syms[index]
    name = obj.section(sec)[pos+add:pos+add+length].decode()
    require(kind == 1 and name.endswith("/boundary.rs"), "object Location")
    return [name, line, col]


def helper(folder, sym, t, dest):
    _, _, body, fields = extract(folder, sym.removeprefix(".text."))
    native = t.body(dest)
    result = dict(start=dest, source_length=len(body), target_length=len(native),
                  source_sha256=sha(body), target_sha256=sha(native))
    if len(body) == len(native):
        rel = [r for r, _ in fields]
        result.update(comparison=compare(body, native, rel), relocations=rel)
    return result


def one(folder, t, image, peers, case):
    mode, va, caller, prior, insert, step, tag = case
    path = folder / mode
    raw, name, body, fields = extract(path, "6record17h")
    obj = uw.Object(raw.data)
    frame, = [obj.frame(sec, pos) for names, sec, pos, size in obj.functions()
              if name in names and size == len(body)]
    code = t.body(va)
    require(len(body) == len(code) == 1260 and len(t.disassemble(va, code)) == 260, mode)
    parent = t.body(caller)
    require([i.address for i in t.disassemble(caller, parent)
             if i.mnemonic == "call" and i.op_str == hex(va)] == [caller+0x183], "caller")
    rel = [r for r, _ in fields]
    stats = compare(body, code, rel)
    require(stats["relocation_qualified"] and stats["non_relocation_bytes"] == 1184, stats)
    fixed = sorted(set(range(1260)) - {r["offset"]+j for r in rel for j in range(4)})

    def same(blob):
        return len(blob) == len(body) and all(blob[k] == body[k] for k in fixed)

    hits = [a for a in peers if same(t.body(a))]
    require(hits == [va] and not same(code[:-1]) and not same(code+b"\0"), "extent/twin")
    for k in fixed:
        bad = bytearray(code)
        bad[k] ^= 1
        require(not same(bad), "fixed byte")
    require([body[k] for k in (0x297, 0x441)] == [tag, tag], "event codes")
    expected = [0x64e6470, 0x64e4f18, 0x64dfb50, 0x64e6478, 0x277e390, prior,
                0x643b2f0, 0x64e4ea8, 0x64df4a0, insert, 0x643b308, 0x64e4ea8,
                step, 0x277d220, 0x64df4a0, 0x63f0a50, 0x277d220, 0x63f0a50, 0x64df4c0]
    edges = refs(t, va, code)
    require(list(edges) == [r["offset"] for r in rel] and list(edges.values()) == expected,
            "target edges")
    bindings, placed = [], bytearray(body)
    for (r, sym), token, dest in zip(fields, TOKENS, expected, strict=True):
        k = r["offset"]
        kind = 2 if dest in LOC else 9 if dest in SLOTS or dest == 0x64dfb50 else 4
        require(token in sym and r == dict(offset=k, width=4, kind=kind, addend=-4)
                and body[k:k+4] == bytes(4), sym)
        binding = dict(offset=k, symbol=sym, target=dest)
        if dest in LOC:
            require(location(t, dest) == LOC[dest], "target Location")
            binding.update(source_location=descriptor(obj, sym), target_location=LOC[dest])
        if dest in SLOTS:
            require(t.relative[dest] == SLOTS[dest], "GOT")
            binding["resolved"] = SLOTS[dest]
        bindings.append(binding)
        struct.pack_into("<i", placed, k, dest-va-k-4)
        bad = bytearray(code)
        bad[k] ^= 1
        require(same(bad) and refs(t, va, bad)[k] != dest, "redirect")
    require(placed == code, "relink at observed addresses")
    native = image.frame(va)
    diff = uw.differences(frame, native)
    require(diff == ["cfa", "personality"] and uw.trimmed(frame["cfa"]) == native["cfa"]
            and frame["personality"] == uw.TARGET_NAMES[int(native["personality"], 16)]
            and frame["sites"] == native["sites"] and len(frame["sites"]) == 7, "unwind")
    checks = [helper(path, fields[i][1], t, expected[i]) for i in (4, 5, 9, 12, 13)]
    return body, dict(start=va, end=va+len(code), fde=t.fdes[va]["fde"], caller=caller,
                      call=caller+0x183, caller_sha256=sha(parent), source_symbol=name,
                      source_offset=1260 if mode == "abci" else 0, source_body_sha256=sha(body),
                      target_body_sha256=sha(code), comparison=stats, relocations=rel,
                      bindings=bindings, peers_matching=hits, helpers=checks, object_frame=frame,
                      target_frame=native, unwind_differences=diff)


def main():
    first, second = map(Path, sys.argv[1:3])
    require(first.resolve() != second.resolve(), "two builds")
    t = Target()
    require(sha(t.data) == SHA, "node #115")
    check_import(t)
    im = uw.Image(t.data)
    peers = [a for a, f in t.fdes.items() if f["end"]-a == 1260]
    rows, bodies = [], b""
    print("node #115", SHA, "same-size FDEs", len(peers))
    for case in CASES:
        body, row = one(first, t, im, peers, case)
        require((body, row) == one(second, t, im, peers, case), "build repeat")
        rows.append(row)
        bodies += body
        print(hex(row["start"]), "raw", row["comparison"]["raw_equal_bytes"],
              "fixed 1184/1184, 19 fields, 7 LSDA sites, one FDE hit")
        for h in row["helpers"]:
            print("helper", hex(h["start"]), h["source_length"], h["target_length"],
                  h.get("comparison", {}).get("relocation_qualified", "extent mismatch"))
    require([i for i in range(1260) if bodies[i] != bodies[1260+i]] == [0x297, 0x441], "tags")
    doc = dict(target_sha256=SHA, same_size_fdes=len(peers), records=rows)
    for name, data in [("bodies.bin", bodies),
                       ("census.json", json.dumps(doc, indent=2, default=bytes.hex, sort_keys=True).encode()+b"\n")]:
        if sys.argv[3:] == ["--write"]:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, name)
        print(name, sha(data))
    print("PASS two builds, per build 2368 fixed mutations, 38 redirects, 4 size controls")


if __name__ == "__main__":
    main()
