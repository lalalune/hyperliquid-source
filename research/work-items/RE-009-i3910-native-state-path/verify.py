#!/usr/bin/env python3
"""#3910. Read-only native startup checkpoint path, Linux node #115."""
import argparse
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
WORK = Path("research/work-items")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(blob):
    return sha256(blob).hexdigest()


def load(path, name):
    spec = spec_from_file_location(name, path)
    mod = module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def pin():
    for line in (HERE / "PINNED.sha256").read_text().splitlines():
        expected, path = line.split("  ")
        require(digest(Path(path).read_bytes()) == expected, "input changed: " + path)
    require(capstone.__version__ == "5.0.7", "pinned Capstone")


def prior(elf, ext):
    # The selector replays the join checker, plus 51 NOPs and three branch controls.
    selected = selector.validate()
    require(selected == json.loads((selector.HERE / "trace.json").read_bytes()), "selector replay")
    names = {}
    for mod in (chain.v, chain):
        archived = json.loads(mod.RECORDS.read_bytes())
        archived.pop("corruption_controls")
        require(archived == json.loads(json.dumps(mod.derive(elf.data, ext))), mod.HERE.name)
        names[mod.HERE.name] = "derived without archived corruption cases"
    for suffix in ("restore-mode1-row-source", "restore-mode1-admission"):
        name = "RE-009-node115-" + suffix
        data = json.loads((WORK / name / "records.json").read_bytes())
        require(data["target_sha256"] == SHA, name)
        for a, b, n in data["extents"].values():
            require(int(a, 16) + n == int(b, 16) == ext[int(a, 16)], name + " extent")
        for addr, (_, raw, *_) in data["observed"].items():
            join.exact(elf, int(addr, 16), raw, name)
        names[name] = dict(extents=len(data["extents"]), instructions=len(data["observed"]))
    for name, key in (("RE-009-node115-restore-mode-dispatch", "observations"),
                      ("RE-012-node115-gossip-joined-digest", "instructions")):
        data = json.loads((WORK / name / "records.json").read_bytes())
        require(data["target_sha256"] == SHA, name)
        for addr, raw in data[key].items():
            join.exact(elf, int(addr, 16), raw if isinstance(raw, str) else raw[0], name)
        names[name] = {key: len(data[key])}
    name = "RE-009-node115-abci-blake3-root"
    data = json.loads((WORK / name / "records.json").read_bytes())
    require(data["target"]["sha256"] == SHA, name)
    for row in data["fdes"]:
        require(ext[int(row["start"], 16)] == int(row["end"], 16), "root extent")
    for row in data["anchors"]:
        join.exact(elf, int(row["va"], 16), row["bytes"], name)
    for row in data["relocation_slots"]:
        require(elf.slot(int(row["slot"], 16)) == ("relative", int(row["target"], 16)), "root slot")
    table = data["finalize_jump_table"]
    require(list(map(hex, elf.table(int(table["base"], 16), len(table["arms"])))) == table["arms"],
            "finalization dispatch")
    names[name] = dict(anchors=len(data["anchors"]), slots=len(data["relocation_slots"]),
                       fdes=len(data["fdes"]), arms=len(table["arms"]))
    return dict(confirmed=names, selector=selected["selector_body_sha256"],
                missing=selected["panic_location"], panic=selected["panic_text"])


def check():
    pin()
    global selector, chain, join
    selector = load(WORK / "RE-009-i3910-startup-selector/check.py", "native_selector")
    join = selector.join
    chain = load(WORK / "RE-012-node115-startup-join-chain-compare/verify.py", "native_chain")
    image = join.TARGET.read_bytes()
    require(digest(image) == SHA == join.DIGEST == chain.v.DIGEST, "ELF identity")
    _, entries, _ = join.fde_extents(image)
    ext = {r["start"]: r["end"] for r in entries if r["section"] == ".text"}
    del entries
    elf = join.Elf(image)
    result = dict(target_sha256=SHA, capstone=capstone.__version__, prior=prior(elf, ext))
    result["prior"].update(corroboration(elf, ext))
    result.update(audit(elf, ext))
    return result


# Frame start, slice entry (None means frame entry), common end, selected sites,
# all projected normal paths. A path is a word over site names, not a runtime count.
def plans():
    cleanup = {"", "probe", "probe remove", "probe remove dispose"}
    save = {"height", "height dispose_height"}
    copies = {"live marker " + suffix for suffix in save}
    copies.update("live marker backup touch " + x + "sidecar " + y + suffix
                  for x in ("", "dispose_touch ") for y in ("", "copy ") for suffix in save)
    combine = " e0 a0 e1 a1 e2 a2 save deliver"
    return {
        "cleanup_path": (0x25d3e50, None, 0x25d3ef6,
                         {0x25d3e97: "base", 0x25d3ed0: "child"}, {"base child"}),
        "fold": (0x37befd0, None, 0x37bf0e0, {0x37bf00c: "open"}, {"open"}),
        "capture": (0x4e46090, None, 0x4e4613d,
                    {0x4e460c1: "context", 0x4e46129: "direct", 0x4e461c9: "scoped"},
                    {"context direct", "context scoped"}),
        "digest": (0x41c5140, None, 0x41c53d7,
                   {0x41c51a5: "variant1", 0x41c5211: "other", 0x41c526f: "zero_hi",
                    0x41c5273: "zero_lo", 0x41c5387: "update", 0x41c539a: "finalize",
                    0x41c53aa: "hash_hi", 0x41c53ae: "hash_lo"},
                   {p + q for p in ("variant1 ", "other ")
                    for q in ("zero_hi zero_lo", "update finalize hash_hi hash_lo")}),
        "caller": (0x2ad7140, 0x2ad9fcc, 0x2ada41c,
                   {0x2ad9fcc: "join", 0x2ada3d2: "probe", 0x2ada402: "remove",
                    0x2ada412: "dispose", 0x2ada414: "reload"},
                   {"join"} | {"join " + w + " reload" for w in cleanup if w}),
        "join": (0x56467d0, None, 0x5646df6,
                 {0x564699b: "unwind42", 0x5646ad7: "forward",
                  0x5646b07: "height3a", 0x5646b29: "drop_decoded",
                  0x5646a27: "select", 0x5646ba2: "build", 0x5646ba8: "chain",
                  0x5646c37: "chain43", 0x5646bdb: "capture", 0x5646bf0: "digest",
                  0x5646cad: "equal", 0x5646ccd: "digest3c", 0x5646cee: "drop_built",
                  0x5646cfd: "free", 0x5646ef8: "ok44"},
                 {"unwind42", "forward", "height3a drop_decoded",
                  "select build chain chain43 drop_built free",
                  "select build chain capture digest equal digest3c drop_built free",
                  "select build chain capture digest equal ok44"}),
        "builder": (0x3c13610, None, 0x3c136ac,
                    {0x3c13665: "materialize", 0x3c13689: "box", 0x3c13699: "free_decoded"},
                    {"materialize box free_decoded"}),
        "materialize": (0x3c2e860, None, 0x3c2f2d4,
                        {0x3c2ec16: "compose", 0x3c2f00a: "copy_head"}, {"compose copy_head"}),
        "compose": (0x434b9f0, None, 0x434bcf3,
                    {0x434bb32: "home", 0x434bb4f: "mode1", 0x434bb5e: "hub",
                     0x434bb73: "hashes"}, {"home mode1 hub hashes"}),
        "home": (0x38b3830, None, 0x38b39c5,
                 {0x38b392f: "probe", 0x38b3956: "remove", 0x38b3966: "dispose"}, cleanup),
        "mode1": (0x44681e0, None, 0x4468816,
                  {0x44682ad: "exists", 0x44682cf: "mkdir", 0x4468379: "live",
                   0x4468494: "marker", 0x44684dc: "backup", 0x446851e: "touch",
                   0x446852f: "dispose_touch", 0x44685a6: "sidecar", 0x446860a: "copy",
                   0x4468700: "mode0", 0x446878f: "height", 0x446879f: "dispose_height"},
                  {p + q for p in ("exists ", "exists mkdir ") for q in copies}),
        "hub": (0x38b3ad0, None, 0x38b3dc5,
                {0x38b3b70: "path", 0x38b3b94: "tag2", 0x38b3be9: "fold"}, {"path tag2 fold"}),
        "hashes": (0x38c2690, None, 0x38c2977,
                   {0x38c2749: "load", 0x38c27a8: "dispose_error",
                    0x38c27ec: "some0", 0x38c280b: "some1", 0x38c282a: "some2",
                    0x38c284a: "e0", 0x38c2867: "a0", 0x38c287c: "e1",
                    0x38c2899: "a1", 0x38c28ae: "e2", 0x38c28c8: "a2",
                    0x38c292d: "save", 0x38c2947: "deliver"},
                   {"load dispose_error" + combine, "load some0 some1 some2" + combine}),
        "save": (0x38c2580, None, 0x38c266e,
                 {0x38c263b: "write", 0x38c264b: "dispose"}, {"write", "write dispose"}),
    }


def paths(ops, plan):
    frame, entry, stop, events, expected = plan
    todo = [(entry or frame, ())]
    seen, results, terminal = set(), set(), set()
    while todo:
        a, history = todo.pop()
        if (a, history) in seen:
            continue
        seen.add((a, history))
        if a == stop:
            results.add(" ".join(history))
            continue
        if a in events:
            require(events[a] not in history, f"event cycle at {a:#x}")
            history += (events[a],)
        i = ops[a]
        nxt, unresolved = join.successors(i)
        require(not unresolved and i.mnemonic != "ret", f"unhandled exit {a:#x}")
        if a == 0x44682e9:
            # Proved separately by reaching ecx=1 -> ebp -> test bpl,bpl.
            require(nxt == [0x4468692, 0x44682ef], "mode fork")
            nxt = nxt[1:]
        elif a == 0x37befec:
            # Proved separately by the caller's byte 2 at the fold input +0x10.
            require(nxt == [0x37bf0cf, 0x37beff2], "fold fork")
            nxt = nxt[1:]
        elif a == 0x4e460a1:
            require(nxt == [0x4e4611e, 0x4e460a3], "capture mode fork")
            nxt = nxt[1:]
        elif a in (0x41c522d, 0x41c52c3):
            # Same r12 on both sides. Success compares r12+4 to itself.
            # Failure compares r12 to r12+4, necessarily unequal modulo 2^64.
            take = 0x41c52c9 if a == 0x41c522d else 0x41c5233
            require(nxt[0] == take, "serializer sentinel")
            nxt = nxt[:1]
        if not nxt:
            terminal.add(a)
        todo.extend((b, history) for b in nxt)
    require(results == expected, f"{frame:#x} path delta {sorted(results ^ expected)}")
    return dict(frame=hex(frame), entry=hex(entry or frame), end=hex(stop),
                events={hex(a): e for a, e in events.items()}, normal_paths=sorted(results),
                dead_ends=sorted(map(hex, terminal)), visited_instructions=len({a for a, _ in seen}))


def audit(elf, ext):
    frames, bodies, projections, ops = {}, {}, {}, {}
    for name, plan in plans().items():
        lo = plan[0]
        frames[lo] = join.decode(elf, lo, ext[lo])
        bodies[hex(lo)] = dict(end=hex(ext[lo]), sha256=digest(elf.read(lo, ext[lo]-lo)))
        projections[name] = paths(frames[lo], plan)
        ops.update(frames[lo])

    lo = 0x1696db0
    ops.update(join.decode(elf, lo, ext[lo]))
    bodies[hex(lo)] = dict(end=hex(ext[lo]), sha256=digest(elf.read(lo, ext[lo]-lo)))
    anchors = set()
    for row in (HERE / "sites.txt").read_text().splitlines():
        s, expected = row.split(" ", 1)
        a = int(s, 16)
        require(a not in anchors and text(ops[a]) == expected, "site " + s)
        anchors.add(a)
    edges = {hex(pc): resolve(elf, ops[pc], want) for pc, want in CALLS.items()}
    literals = bindings(elf, ops)
    panics = unwraps(elf, ops)
    sites = anchors | set(CALLS) | {int(x, 16) for x in literals if int(x, 16) in ops}
    for item in panics.values():
        sites.update(int(x, 16) for x in item["error_path"])
    raw = {hex(p): ops[p].bytes.hex() for p in sorted(sites)}
    return dict(bodies=bodies, projections=projections, bindings=literals, unwraps=panics,
                edges=edges, instruction_hex=raw, definitions=flow(frames, ext),
                preserved=stable(frames, ext), controls=controls(elf, ext, frames, ops))


CALLS = {
    0x5646d19: 0x635de30, 0x5646e9f: 0x6355830, 0x5646ec1: "memcpy",
    0x4468590: 0x141e3a0, 0x4e460c1: 0x5a9f900, 0x4e46129: 0x4e34ce0,
    0x4e461c9: 0x4e34ce0, 0x41c51a5: 0x41444a0, 0x41c5211: 0x41c6110,
    0x41c52a4: 0x41c6ff0, 0x41c5387: 0x160b3a0, 0x41c539a: 0x160bcd0,
    0x2ad9e93: 0x25d3e50, 0x2ad9fcc: 0x56467d0, 0x2ada3d2: 0x1500a60,
    0x2ada402: 0x1561530, 0x564680d: "pthread_join", 0x5646a27: 0x59ffa30,
    0x5646a7a: 0x6355830, 0x5646a97: "memcpy", 0x5646b29: 0x5634bf0,
    0x5646ba2: 0x3c13610, 0x5646bdb: 0x4e46090, 0x5646bf0: 0x41c5140,
    0x5646cee: 0x5642360, 0x5646cfd: 0x635de30, 0x5646f7a: 0x1680c10,
    0x3c13665: 0x3c2e860, 0x3c13670: 0x6355830, 0x3c13689: "memcpy",
    0x3c13699: 0x635de30, 0x3c2ec16: 0x434b9f0, 0x434bb32: 0x38b3830,
    0x434bb4f: 0x44681e0, 0x434bb5e: 0x38b3ad0, 0x434bb73: 0x38c2690,
    0x38b38bb: 0x1500a60, 0x38b3914: 0x141e3a0, 0x38b392f: 0x1500a60,
    0x38b3956: 0x1561530, 0x44682ad: 0x1500a60, 0x44682cf: 0x5c8f4c0,
    0x4468345: 0x141e3a0, 0x4468379: 0x15028f0, 0x4468482: 0x1696b90,
    0x4468494: 0x1500d20, 0x44684dc: 0x15028f0, 0x4468505: 0x1696b90,
    0x446851e: 0x1505a50, 0x44685a6: 0x1500d20, 0x446860a: 0x1505de0,
    0x4468700: 0x15028f0, 0x446878f: 0x422f320, 0x38b3b70: 0x15020f0,
    0x38b3be9: 0x37befd0, 0x37bf00c: 0x4524660, 0x38c272a: 0x141e3a0,
    0x38c2749: 0x422e730, 0x38c284a: 0x3d4cbe0, 0x38c2867: 0x3c27f30,
    0x38c287c: 0x3d4c7c0, 0x38c2899: 0x3c284f0, 0x38c28ae: 0x3d4d000,
    0x38c28c8: 0x3c28210, 0x38c292d: 0x38c2580, 0x38c2947: "memcpy",
    0x38c25cf: 0x141e3a0, 0x38c263b: 0x422f030,
}


def text(i):
    return (i.mnemonic + " " + i.op_str).strip()


def resolve(elf, i, expected):
    require(i.mnemonic == "call", f"non-call at {i.address:#x}")
    kind, target = join.call_target(elf, i)
    require(target == expected, f"wrong callee at {i.address:#x}")
    return [kind, hex(target) if type(target) is int else target]


def address(i):
    require(i.mnemonic in ("lea", "mov") and "[rip " in i.op_str, f"not RIP-relative {i.address:#x}")
    return join.rip_target(i, i.operands[1])


def unwraps(elf, ops):
    # (test branch, message, Location, unwrap call, exact Rust source)
    result = {}
    msg = b"called `Result::unwrap()` on an `Err` value"
    for branch, literal, loc, call, source in (
        (0x44682d8, 0x446898e, 0x446899c, 0x44689ad, "db/src/db_home.rs:286:44"),
        (0x4468382, 0x4468881, 0x446888f, 0x44688a0, "db/src/db_home.rs:291:88"),
        (0x44684ef, 0x44688eb, 0x44688f9, 0x446890a, "db/src/db_home.rs:302:106"),
        (0x4468613, 0x4468955, 0x4468963, 0x4468974, "db/src/db_home.rs:310:34"),
        (0x38b3b79, 0x38b3e35, 0x38b3e43, 0x38b3e54, "db/src/db_hub.rs:25:38"),
    ):
        require(elf.read(address(ops[literal]), len(msg)) == msg, "unwrap literal")
        require(elf.location(address(ops[loc])) == source, "unwrap Location")
        site = resolve(elf, ops[call], 0x1680c30)
        require(ops[branch].mnemonic == "jne", "error polarity")
        a = join.successors(ops[branch])[0][0]
        line = []
        while ops[a].mnemonic != "ud2":
            require(a not in line and len(line) < 20, "unexpected panic loop")
            line.append(a)
            nxt, indirect = join.successors(ops[a])
            require(len(nxt) == 1 and not indirect, "panic escapes to normal return")
            a = nxt[0]
        require(line[-1] == call or line[-2] == call, "missing unwrap")
        require(literal in line and loc in line and text(ops[line[line.index(call)-1]]) == "mov esi, 0x2b"
                and ops[literal].op_str.startswith("rdi, ") and ops[loc].op_str.startswith("r8, "),
                "panic arguments")
        result[hex(branch)] = dict(location=source, call=hex(call), edge=site,
                                   message=msg.decode(), error_path=[hex(p) for p in line+[a]])
    return result


def bindings(elf, ops):
    refs = {}
    for pc, target in (
        (0x1696de9, 0x459a58), (0x446857f, 0x44f3c9),
        (0x25d3e70, 0x25eb3b0), (0x25d3e9f, 0x2506030),
        (0x25d3e7c, 0x434739), (0x25d3ec1, 0x43aa84),
        (0x2ada3ec, 0x4659e8), (0x38b3943, 0x4659e8),
        (0x38b386d, 0x1696d50), (0x4468228, 0x1696d50),
        (0x38b3903, 0x43aa84), (0x4468334, 0x43aa84),
        (0x44685d9, 0x44f3c9), (0x38c2718, 0x44f3c9), (0x38c25be, 0x44f3c9),
    ):
        require(ops[pc].mnemonic == "lea" and address(ops[pc]) == target, f"address {pc:#x}")
        refs[hex(pc)] = hex(target)
    for pc, want in ((0x25d3e83, 0x141e3a0), (0x3c2ec6a, "memcpy"),
                     (0x38c277c, "memcpy"), (0x38c27dd, "memcpy"), (0x38c25e1, "memcpy"),
                     (0x38b38f7, 0x1696db0), (0x4468328, 0x1696db0), (0x25d3eb5, 0x1689420)):
        slot = address(ops[pc])
        kind, target = elf.slot(slot)
        require(ops[pc].mnemonic == "mov" and want == target, "slot")
        refs[hex(pc)] = [hex(slot), kind, hex(target) if type(target) is int else target]
    require(refs["0x38b38f7"] == refs["0x4468328"], "shard formatter slot")
    for pc, string in ((0x434739, b"\xc0\x0b/checkpoint\0"), (0x43aa84, b"\xc0\x01/\xc0\0"),
                       (0x44f3c9, b"\xc0\x0f/lt_hashes.json\0"), (0x4659e8, b"remove_dir"),
                       (0x459a58, b"EvmState")):
        require(elf.read(pc, len(string)) == string, f"format {pc:#x}")
        refs[hex(pc)] = string.hex()
    for pc, expected in ((0x446835b, "db/src/db_home.rs:291:13"),
                         (0x44684c4, "db/src/db_home.rs:302:21"),
                         (0x44685fa, "db/src/db_home.rs:309:29"),
                         (0x4468782, "db/src/db_home.rs:317:27"),
                         (0x38c273a, "l1/src/evm/evm_db.rs:189:67"),
                         (0x38c262e, "l1/src/evm/hash.rs:68:27")):
        require(elf.location(address(ops[pc])) == expected, "Location")
        refs[hex(pc)] = expected
    return refs


def flow(frames, ext):
    goals = {}
    for row in (HERE / "flow.txt").read_text().splitlines():
        label, *queries = row.split()
        if not queries:
            lo, start, end, _, _ = plans()[label]
            if label == "caller":
                start = 0x2ad9e7a  # includes the pre-join cleanup path recomputation
            ops = frames[lo]
            seen, indirect, external = join.reach(ops, lo, ext[lo], [start or lo], [end])
            require(not indirect and not external, "unhandled flow")
            preds = join.preds_of(ops, seen)
            continue
        goal = int(label, 16)
        require(goal in seen, "unreachable " + label)
        for query in queries:
            key, value = query.split("=")
            if key.startswith("s"):
                slot = int(key[1:], 16)
                def writer(i):
                    return join.mem_write(i, "rsp", slot, slot + 8)
            else:
                def writer(i):
                    return join.writes(i, key)
            writers, roots = join.reaching(ops, preds, goal, writer)
            require(not roots and writers == {int(x, 16) for x in value.split(",")},
                    f"reaching {label} {key} got {sorted(map(hex, writers))} roots {sorted(map(hex, roots))}")
            goals.setdefault(hex(goal), {})[key] = sorted(map(hex, writers))
    return goals


def corroboration(elf, ext):
    """Cross-check independent static and Rust compiler records. No new placement."""
    name = "RE-012-node115-joined-state-provenance"
    old = json.loads((WORK / name / "records.json").read_bytes())
    require(old["target_sha256"] == SHA, name)
    windows = old["windows"] + old["cited_only_not_claimed"]
    for row in windows:
        a, b = int(row["start"], 16), int(row["end"], 16)
        require(ext[int(row["fde"][0], 16)] == int(row["fde"][1], 16), name + " extent")
        require(digest(elf.read(a, b - a)) == row["sha256"], name + " span")
        for pc, raw, _ in row["rows"]:
            join.exact(elf, int(pc, 16), raw, name)
    for slot, dest in old["relocations"].items():
        require(elf.slot(int(slot, 16)) == ("relative", int(dest, 16)), name)
    for slot, dest in old["imports"].items():
        require(elf.slot(int(slot, 16)) == ("import", dest), name)
    summary = {name: dict(windows=len(old["windows"]), context=len(old["cited_only_not_claimed"]))}

    name = "RE-017-abci-root-tree-115"
    old = json.loads((WORK / name / "summary.json").read_bytes())
    require(old["target_sha256"] == SHA, name)
    lines = (WORK / name / "windows.tsv").read_text().splitlines()[1:]
    for row in lines:
        label, _, a, b, _, raw = row.split("\t")
        require(len(raw) == 2 * (int(b, 16) - int(a, 16)), label)
        join.exact(elf, int(a, 16), raw, label)
    require(len(lines) == old["context_windows"] + old["selected_windows"], "tree window count")
    summary[name] = dict(windows=len(lines))

    root = WORK / "RE-009-i3923-abci-root-digest"
    pair = WORK / "RE-009-i3923-abci-root-error-call"
    prior = json.loads((root / "records.json").read_bytes())
    linked = json.loads((pair / "records.json").read_bytes())
    require(prior["target_sha256"] == linked["target_sha256"] == SHA, "compiler targets")
    require(prior["probe_sha256"] == linked["source_sha256"] == digest((root / "digest.rs").read_bytes()),
            "digest.rs")
    for key, f, lo, raw in (("root", root / "body.bin", 0x41c5140, 666),
                            ("drop", pair / "drop.bin", 0x41c6ff0, 189)):
        ref = linked["comparison"][key]
        compiled = f.read_bytes()
        target = elf.read(lo, ext[lo] - lo)
        require(ref["start"] == lo and ref["end"] == ext[lo] and len(compiled) == len(target),
                "saved Rust extent")
        require(digest(target) == ref["target_body_sha256"] and digest(compiled) == ref["source_body_sha256"],
                "saved Rust hashes")
        if key == "root":
            require(prior["records"][0]["source_body_sha256"] == digest(compiled), "earlier probe")
        masked = set()
        for relocation, link in zip(ref["relocations"], ref["bindings"], strict=True):
            offset = relocation["offset"]
            require(offset == link["offset"] and relocation["kind"] == link["kind"] in (2, 4, 9),
                    "saved Rust bindings")
            field = set(range(offset, offset + 4))
            require(not field & masked and offset + 4 <= len(target), "overlapping masks")
            masked.update(field)
            addr = lo + offset + 4 + int.from_bytes(target[offset:offset+4], "little", signed=True)
            if link["kind"] == 9:
                require(addr == int(link["slot"], 16), "GOT operand")
                kind, addr = elf.slot(addr)
                require(kind == "relative", "GOT resolution")
            require(addr == int(link["node"], 16), "binding target")
        diff = {i for i, (a, b) in enumerate(zip(compiled, target)) if a != b}
        require(diff <= masked and len(target) - len(diff) == raw, "saved Rust comparison")
        summary[f.parent.name] = dict(function=hex(lo), size=len(target), raw_equal=raw,
                                      masked_bytes=len(masked), unmasked_equal=len(target) - len(masked))
    return summary


def stable(frames, ext):
    # Only explicit RSP-relative writes. Each entry starts after the producer call.
    records = {}
    for label, start, stop, a, b in (
        ("caller", 0x2ad9e98, 0x2ada3c2, 0x58, 0x68),
        ("caller", 0x2ad9fd2, 0x2ada414, 0x220, 0x221),
        ("join", 0x5646a2c, 0x5646a61, 0x80, 0xa0),
        ("join", 0x5646be0, 0x5646bf0, 0x80, 0xb8),
        ("join", 0x5646bf6, 0x5646c7d, 0x180, 0x1a0),
        ("join", 0x5646c7d, 0x5646cbb, 0x180, 0x1a0),
        ("compose", 0x434bb37, 0x434bb4f, 0xa0, 0xd0),
        ("compose", 0x434bb54, 0x434bb5e, 0xd0, 0x100),
        ("hashes", 0x38c274e, 0x38c2758, 0x930, 0x940),
    ):
        frame = plans()[label][0]
        ops = frames[frame]
        nodes, indirect, external = join.reach(ops, frame, ext[frame], [start], [stop, plans()[label][2]])
        require(not indirect and not external and stop in nodes, f"slice exit {start:#x} {indirect} {external}")
        preds = join.preds_of(ops, nodes)
        corridor, todo = set(), [stop]
        while todo:
            pc = todo.pop()
            if pc not in corridor:
                todo.extend(preds.get(pc, ()))
                corridor.add(pc)
        require(start in corridor, "missing producer")
        for pc in corridor - {stop}:
            require(not join.mem_write(ops[pc], "rsp", a, b), f"overlapping store {pc:#x}")
            require(ops[pc].mnemonic == "call" or not join.writes(ops[pc], "rsp"), f"stack moved {pc:#x}")
        records[hex(start)] = dict(end=hex(stop), rsp_offsets=[hex(a), hex(b)], nodes=len(corridor))
    return records


def patch(op, offset, data):
    raw = bytearray(op.bytes)
    raw[offset:offset+len(data)] = data
    instructions = list(join.MD.disasm(bytes(raw), op.address))
    require(len(instructions) == 1 and instructions[0].size == op.size and raw != op.bytes, "invalid control")
    return instructions[0]


def redirect(op, dest):
    d = dest - (op.address + op.size)
    return patch(op, op.imm_offset, d.to_bytes(op.imm_size, "little", signed=True))


def controls(elf, ext, frames, ops):
    """Mutations operate on decoded copies, after authentication and without site equality."""
    cases = {}

    def reject(mutated, expected, action):
        pc = mutated.address
        try:
            action()
        except ValueError as e:
            message = str(e)
            require(expected in message, f"wrong rejection {message}")
            cases[hex(pc)] = dict(original=ops[pc].bytes.hex(), changed=mutated.bytes.hex(),
                                  replacement=text(mutated), reason=message)
            return
        raise ValueError(f"accepted control at {pc:#x}")

    for label, addresses in (
        ("caller", (0x2ad9fdd, 0x2ada3da, 0x2ada40a)),
        ("join", (0x5646a09, 0x5646bb7, 0x5646cad)),
        ("home", (0x38b38c9, 0x38b3937, 0x38b395e)),
        ("mode1", (0x44682b5, 0x44684b4, 0x4468527, 0x44685ae, 0x4468797)),
        ("hashes", (0x38c2756,)), ("save", (0x38c2643,)),
        ("capture", (0x4e460d0,)), ("digest", (0x41c51b7, 0x41c521a)),
    ):
        plan = plans()[label]
        for pc in addresses:
            i = ops[pc]
            m = redirect(i, pc + i.size)
            reject(m, "path delta", lambda: paths(frames[plan[0]] | {pc: m}, plan))

    for pc, alternative in ((0x5646bdb, 0x41c5140), (0x434bb4f, 0x38b3ad0), (0x38c292d, 0x422f030)):
        m = redirect(ops[pc], alternative)
        reject(m, "wrong callee", lambda: resolve(elf, m, CALLS[pc]))
    for frame, pc, offset, byte, failure in (
        (0x56467d0, 0x5646b5a, 4, 0x60, "reaching 5646ba2 s158"),
        (0x434b9f0, 0x434bb4a, 0, 0xba, "reaching 434bb4f rdx"),
        (0x44681e0, 0x4468365, 4, 0xd0, "reaching 44684ce sd8"),
        (0x41c5140, 0x41c526c, 2, 0xc9, "reaching 41c526f xmm0"),
    ):
        m = patch(ops[pc], offset, bytes([byte]))
        reject(m, failure, lambda: flow(frames | {frame: frames[frame] | {pc: m}}, ext))
    for pc, dest in ((0x4468382, 0x44688e6), (0x44684ef, 0x4468950), (0x4468613, 0x446887c)):
        m = redirect(ops[pc], dest)
        reject(m, "missing unwrap", lambda: unwraps(elf, ops | {pc: m}))
    return cases


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False, description=__doc__)
    parser.add_argument("--write", action="store_true", help="regenerate only the private path report")
    args = parser.parse_args()
    result = check()
    output = HERE / "path.json"
    report = (json.dumps(result, sort_keys=True, indent=2) + "\n").encode()
    if args.write:
        output.write_bytes(report)
    require(output.read_bytes() == report, "path.json differs")
    print("Linux node #115", SHA, "Capstone", capstone.__version__)
    print("Pinned inputs", len((HERE / "PINNED.sha256").read_text().splitlines()))
    print("Verified", len(result["bodies"]), "FDE extents,", len(result["instruction_hex"]), "sites,",
          len(result["edges"]), "call targets,", len(result["unwraps"]), "Result unwrap edges")
    print("Verified", sum(map(len, result["definitions"].values())), "reaching definitions")
    print("Verified", len(result["preserved"]), "slices without explicit overlapping stack writes")
    for name, plan in result["projections"].items():
        print(plan["frame"], name, len(plan["normal_paths"]), "normal path projections")
    for key in ("RE-009-i3923-abci-root-digest", "RE-009-i3923-abci-root-error-call"):
        old = result["prior"][key]
        print("Saved Rust", old["function"], old["raw_equal"], "/", old["size"], "raw,",
              old["unmasked_equal"], "of", old["size"] - old["masked_bytes"], "outside relocation fields")
    print("Rejected", len(result["controls"]), "mutations plus replayed selector controls")
    print("PASS static", digest(report), "path.json")


if __name__ == "__main__":
    main()
