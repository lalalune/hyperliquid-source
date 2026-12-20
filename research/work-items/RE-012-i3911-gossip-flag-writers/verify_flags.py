"""Require the former three one-byte misses to pass the full linked comparison."""
import json
import flow
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "RE-012-i3911-gossip-transfer-reports"
sys.path.insert(0, str(BASE))
import match_gossip as prior
from producers import CASES, ERRORS, FLAGS, base, q, r, p, elf, require, producers

NEW = [row for name, (_, row, *_) in CASES.items() if name in FLAGS]
STATE, HELLO, ERROR = NEW
IP, WORD = prior.IP, prior.WORD


def archived():
    """Replay the old instruction alignment using only the old sections."""
    old = json.loads((BASE / "records.json").read_bytes())
    require(old["sha256"] == r.SHA and [row["start"] for row in old["unequal"]] == NEW,
            "archived flags")
    for row in old["unequal"]:
        a = row["start"]
        before = bytes.fromhex(row["unplaced"])
        fields = [{k: value for k, value in f.items() if k != "native_offset"} for f in row["fields"]]
        replay = prior.intermediate(a, before, fields, row["compiler_sites"])
        require(json.loads(json.dumps(replay)) == row, "prior comparison changed")
    return old


def origins():
    old = archived()
    actual = json.loads(json.dumps(producers()))
    require(actual == old["producers"], "producer drift")
    selected = [entry for entry in actual if entry["name"] in FLAGS]
    require(len(selected) == 6, "two listener paths per label")
    for entry in selected:
        name = entry["name"]
        require([28 if name == "state_error" else 20, "byte"] in entry["stores"], "flag store")
        print("event", name, hex(entry["producer"]), hex(entry["call"]), hex(entry["row"]))
    for a in NEW:
        pos = prior.FLAG_POS[a]
        reg = "bpl" if a == HELLO else "r13b"
        ops = {i.address: i for i in r.decode(r.body(a))}
        flag = ops[pos]
        require((flag.mnemonic, flag.op_str, flag.size) == ("test", reg + ", 1", 4),
                "bit zero selection")
        require(ops[pos+4].mnemonic == "cmovne" and ops[pos+8].mnemonic == "movzx"
                and ops[pos+8].op_str.endswith(", " + reg) and ops[pos+12].mnemonic == "xor"
                and ops[pos+12].op_str.endswith(", 5"), "literal and length")
        require(q.GOALS[a].count(prior.BOOL[0]) == 1 and q.GOALS[a].count(prior.BOOL[1]) == 1,
                "both JSON tokens")
        for bit in (0, 1):
            literal = b"true" if bit else b"false"
            addr = prior.BOOL[0 if bit else 1]
            require(r.read(addr, bit ^ 5) == literal, "boolean literal")
        print("predicate", hex(a+pos), bytes(flag.bytes).hex(), "false 5 true 4")
    return selected


def inspect(folder, sources):
    paths = [p0 for p0 in sorted(folder.glob("hl.*.o"))
             if p0.name.startswith(("hl.node.", "hl.base.", "hl.std-"))]
    funcs, objects = q.object_row(paths)
    app = elf.Image((folder / "hl").read_bytes())
    for slot in (r.COPY, r.RESUME, q.CLOSE):
        p.import_at(q.stream.target(), slot, q.IMPORTS[slot])
    names = prior.roots(funcs, app)
    profile = (folder.parent / "profile.log").read_text().splitlines()
    for tag, (_, row, *_) in CASES.items():
        owned = [s for s in profile if " inlined into '" + names[row] + "'" in s]
        require(sum("12begin_tagged17h" in s.split(" inlined into ")[0] for s in owned) == 1,
                "shared label formatter")
        require(sum("18format_escaped_str17h" in s.split(" inlined into ")[0] for s in owned)
                == int(tag in ERRORS), "owned message")
    functions = {(n, value) for n, kind, value in app._symtab(".symtab", ".strtab") if kind == 2}
    buf, records = bytearray(), []
    old = json.loads((BASE / "records.json").read_bytes())
    peers = {row["start"]: row for row in old["records"]}
    previous = {row["start"]: row for row in old["unequal"]}
    checked = set()
    bindings, definitions, tables = {}, {}, {}
    for a, goals in q.GOALS.items():
        name = names[a]
        if a in definitions:
            obj, sec = definitions[a]
            require((obj, sec) in funcs[name], "definition identity")
        else:
            (obj, sec), = funcs[name]
        raw, native = obj.section(sec), r.body(a)
        require(len(native) == q.stream.target().frame(a)["range"], "target FDE")
        pc = bindings[a] if a in bindings else app.symbols[name]
        require((name, pc) in functions, "linked function")
        live = app.body(pc, len(raw))
        local_fields = {}
        visible = []
        for (off, (kind, i, add)), dest in zip(sorted(obj.relocations(sec).items()), goals, strict=True):
            typ, want = q.role(dest)
            label = obj.symbol(i)
            require((kind, add) == (typ, -4) and raw[off:off+4] == bytes(4),
                    f"compiler operand {a:#x}+{off:#x}")
            actual = r.destination(live, pc, off)
            # In the node, itoa and the IPv4 formatter share a 200-byte
            # literal. The local link may keep one copy per producer.
            if dest == base.LOWER[base.LUT]:
                require(dest in q.LITERALS and q.LITERALS[dest] == p.DATA[r.DIGITS], "digit table")
                p.bind(tables, WORD if a == WORD else IP, actual)
            else:
                p.bind(bindings, dest, actual)
            p.bind(local_fields, dest, actual)
            if dest in q.IMPORTS:
                require(label == want, f"import {label}")
                p.import_at(app, actual, want)
            elif dest in q.GOT:
                require(want in label and r.dyn[dest] == q.GOT[dest][0] and app.slots[actual] == label,
                        f"GOT {dest:#x} {label}")
                if dest in (0x64E13D8, 0x64E13E0):
                    n = 256 if dest == 0x64E13D8 else 16
                    require(p.read(app, ".rodata", app.symbols[label], n) == r.read(r.dyn[dest], n),
                            "escape data")
            elif dest in q.DIRECT:
                require(want in label, f"callee {dest:#x} {label}")
                key = p.symbol(label)
                require((key, actual) in functions, f"local symbol {key}")
                p.bind(names, dest, key)
                owner = obj.syms[i][2]
                if owner and dest in q.GOALS:
                    p.bind(definitions, dest, (obj, owner))
            else:
                q.check_data(obj, i, objects, dest, app, actual)
            visible.append(dict(offset=off, width=4, kind=kind, addend=add, role=want, destination=dest))
        require(q.place(raw, a, visible, (pc, local_fields)) == live, "live field sites")
        require(q.place(raw, a, visible) == native, "target placement")
        metadata = q.frame(obj, sec, app, pc, a)
        counts = p.compare(raw, native, visible)
        require(counts["relocation_qualified"], "fixed difference")
        print(hex(a), len(raw), "raw", counts["raw_equal_bytes"],
              "fixed", counts["equal_non_relocation_bytes"], "fields", len(visible),
              "sites", len(metadata["sites"]), r.sha(raw), r.sha(native))
        checked.add(a)
        item = dict(start=a, end=a+len(raw), source_body_sha256=r.sha(raw),
                    target_body_sha256=r.sha(native), relocations=visible,
                    comparison=counts, **metadata)
        if a in previous:
            before = previous[a]
            fields = [dict(offset=f["native_offset"], **{k: f[k] for k in
                      ("width", "kind", "addend", "role", "destination")}) for f in before["fields"]]
            require(len(raw) == before["source_length"]+1 and fields == visible, "one-byte change")
            records.append(dict(**item, source_offset=len(buf), predicate=prior.FLAG_POS[a],
                                old_body_sha256=before["source_sha256"]))
            buf.extend(raw)
        else:
            expected = {key: val for key, val in peers[a].items() if key != "source_offset"}
            require(json.loads(json.dumps(item)) == expected, f"changed companion {a:#x}")
    require(len(set(bindings.values())) == len(bindings), "collapsed destinations")
    require(set(tables) == {WORD, IP} and not set(tables.values()).intersection(bindings.values()),
            "literal identity")
    require(set(peers) | set(NEW) == checked and [row["start"] for row in records] == NEW, "coverage")
    print("complete", len(checked), "unchanged", len(peers), "new", len(records), "bytes", len(buf),
          "fields", sum(len(x["relocations"]) for x in records),
          "sites", sum(len(x["sites"]) for x in records))
    return bytes(buf), dict(sha256=r.SHA, records=records, producers=sources,
                            paths=flow.replay(r, require))
