"""Compare natural history selection and exception paths in node #115."""
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PRIOR = HERE.parent / "RE-009-i3923-catchup-selector-115"
sys.path.insert(0, str(PRIOR))
sys.path.insert(0, str(ROOT / "tools"))
import sites  # noqa: E402


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path / "verify.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


v = load(PRIOR, "selector115")
u = load(HERE.parent / "RE-009-i3923-pair23-B-history-unwind", "history115")
VA, END = v.VA, v.END


def need(condition, label):
    if not condition:
        raise ValueError(label)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encode(doc):
    return (json.dumps(doc, sort_keys=True, separators=(",", ":")) + "\n").encode()


def compile_one(alternate):
    import build

    control = json.loads((PRIOR / "controls.json").read_bytes())["inline_drop"]
    original = build.sources

    def sources(**kwargs):
        rust, mapping = original(**kwargs)
        if alternate:
            select = "let k = match self.0.iter().nth_back(49) { Some((k, _)) => *k, None => return };"
            assign = "self.0 = self.0.split_off(&k);"
            start = rust.index(select)
            stop = rust.index(assign, start) + len(assign)
            need(rust[start:stop].split() == (select + " " + assign).split(), "history source")
            rust = rust[:start] + "if let Some((&k,_))=self.0.iter().rev().nth(49) {" + assign + "}" + rust[stop:]
        return rust, mapping

    with patch.object(build, "sources", sources):
        functions, rows = build.compile_with_sites(control["inline_drops"], propagate=control["thread"],
                                                   split=True, natural=True)
    (body, fields), = [obj for name, obj in functions.items() if "8selector17h" in name]
    return [body.hex(), fields, rows]


def registered():
    objects = json.loads((PRIOR / "natural.json").read_bytes())["objects"]
    record, = [obj for name, obj in objects.items() if "8selector17h" in name]
    return [(PRIOR / "nth_back.bin").read_bytes().hex(), record["fields"]]


def classify(code, rows, fields):
    # The older sites.py has a family for an explicit step wrapper.
    # In the two natural builds the two Iter::next_back instances are
    # the steps. The nine BTreeMap iterator calls stay separate.
    families = []
    counts = {}
    for offset, kind, addend, symbol in fields:
        if "6l1iter" in symbol:
            need("9next_back17h" in symbol and "l1_map..Iter" in symbol, "iterator symbol")
            counts[symbol] = counts.get(symbol, 0) + 1
            symbol = "6engine4step"
        families.append([offset, kind, addend, symbol])
    need(list(counts.values()) == [45, 46], "natural helper counts")
    return sites.classify(code, rows, families)


def exit_paths(ins, pc, by_pc, saved):
    """Enumerate both arms of cleanup tests. Cleanup callees return normally."""
    todo = [(pc, (), ())]
    paths = []
    while todo:
        pc, visited, calls = todo.pop()
        need(pc not in visited and len(visited) < 70 and pc in ins, "cleanup edge")
        i = ins[pc]
        op = i.mnemonic
        need(op in ("test", "cmp", "mov", "lea", "xor", "call", "je", "jne", "jmp"), "cleanup op " + op)
        need(saved not in {u.reg(i.reg_name(r)) for r in i.regs_access()[1]}, "saved exception clobbered")
        if op == "mov":
            need(i.operands[0].type == u.X86_OP_REG, "second cleanup store")
        if op == "call":
            role, n = by_pc[pc]
            need(role in ("_rjem_sdallocx", "end_root..Payload", "_Unwind_Resume"), "cleanup callee")
            calls += ((role, n),)
            if role == "_Unwind_Resume":
                prev = ins[visited[-1]]
                need((prev.mnemonic, prev.op_str) == ("mov", "rdi, " + saved), "resume exception")
                need(calls[-2][0] == "end_root..Payload", "payload release")
                paths.append(calls)
                continue
        visited += (pc,)
        if op.startswith("j"):
            need(i.operands[0].type == u.X86_OP_IMM, "cleanup branch")
            todo.append((i.operands[0].imm, visited, calls))
        if op != "jmp":
            todo.append((pc + i.size, visited, calls))
    need(paths, "missing resume")
    return sorted(paths)


def histories(base, body, frame, roles, records, saved):
    ins = u.decode(base, body)
    by_pc = {base + info[0]: key for key, info in roles.items()}
    sources = {"vec..spec_from_iter": "collect", "collect..FromIterator": "promote", "split_off": "split"}
    producers = [(pc, sources[name]) for pc, (name, _) in by_pc.items() if name in sources]
    drops = [(pc, name) for pc, (name, _) in by_pc.items() if name in ("10dying_next", "Drop$GT$4drop17h")]
    rows = []
    for rec, (prod, kind), (drop, destructor) in zip(records, producers, drops, strict=True):
        need(prod < drop and rec["kind"] == kind, "producer role")
        need((destructor == "10dying_next") == (kind != "split"), "drop role")
        rows.append((int(rec["map_offset"], 16), kind, prod, None, drop, None))
    states = u.trace(base, ins, rows)
    result = []
    for rec, (offset, kind, prod, _, drop, _) in zip(records, rows, strict=True):
        args, before = states[prod], states[drop]
        need(args["rdi"][0] == "stack" and before["rsp"] == ("stack", 0), "stack origin")
        state = u.transfer(ins[drop], before, {})
        if kind == "split":
            need(args["rsi"] == ("ctx", offset) and before["rdi"] == ("ctx", offset + 8), "tree offset")
        else:
            for reg, width in (("rdi", 48), ("rsi", 72)):
                area, pos = before[reg]
                need(area == "stack", "drain scratch")
                for address in range(pos, pos + width, 8):
                    state.pop(address, None)
        pad = u.landing(base, frame, ins[drop])
        need((ins[pad].mnemonic, ins[pad].op_str) == ("mov", saved + ", rax"), "save exception")
        words = {
            offset + 8 * index: value.replace(rec["producer"], hex(prod)) if isinstance(value, str) else value
            for index, value in enumerate(rec["words"])
        }
        for start in (drop + ins[drop].size, pad):
            writes, current, pc = {}, state, start
            for step in range(20):
                i = ins[pc]
                if start != pad and kind != "split" and step < 2:
                    if step == 0:
                        need(i.mnemonic == "cmp" and u.pointer(i, i.operands[0], current) == before["rdi"]
                             and i.operands[1].imm == 0, "drain termination")
                    else:
                        need(i.mnemonic == "jne" and i.operands[0].imm < drop, "drain backedge")
                elif i.mnemonic == "jmp":
                    need(i.operands[0].type == u.X86_OP_IMM, "install jump")
                    pc = i.operands[0].imm
                    continue
                else:
                    need(i.mnemonic in ("mov", "movabs", "movups", "movaps"), "install " + i.mnemonic)
                if start == pad and pc != pad:
                    need(saved not in {u.reg(i.reg_name(r)) for r in i.regs_access()[1]}, "exception lost")
                current = u.transfer(i, current, {}, writes)
                pc += i.size
                if len(writes) >= 4:
                    break
            need(writes == words, "replacement words")
        routes = exit_paths(ins, pc, by_pc, saved)
        result.append(dict(kind=kind, offset=offset, producer=prod, drop=drop, pad=pad, paths=routes))
    need(len({row["pad"] for row in result}) == 6, "distinct pads")
    return result


def compile_pair():
    base = compile_one(False)
    need(base[:2] == registered(), "registered selector and relocations")
    other = compile_one(True)
    return base[2], other


def compare(target, data):
    raw = target.body(VA, END - VA)
    need(target.fdes[VA]["end"] == END and target.fdes[VA]["fde"] == 0x119BD3C, "selector range")
    frame = target.frame(VA)
    need(len(frame["sites"]) == 27, "target exception regions")
    native_code = v.decode(raw, VA)
    v.validate(v.analyze(raw), True)
    native = sites.classify(native_code, frame["sites"])
    original = u.proof(VA, u.decode(VA, raw), frame)
    history = histories(VA, raw, frame, native, original, "r12")
    report = {"node": {"instructions": len(native_code), "sha256": sha(raw), "history": history}}
    rows, reverse = data
    for label, (body, fields, regions) in (("nth_back", [*registered(), rows]), ("reverse", reverse)):
        body = bytes.fromhex(body)
        code = v.decode(body, 0)
        analysis = v.analyze(body, fields)
        v.validate(analysis, False)
        need([it["near"] for it in analysis["iterators"]] == [45, 46], "near branches")
        need(len(regions) == 27 and len(fields) == 203, "compiler layout")
        roles = classify(code, regions, fields)
        calls = sites.compare(native, roles)
        order = [i for i, (a, b) in enumerate(zip(native, roles, strict=True)) if a != b]
        if label == "nth_back":
            need(order == [60, 64, 137, 141], "registered call order")
            need([x[:2] for x in calls["differences"]] ==
                 [["_rjem_sdallocx", 2], ["_rjem_sdallocx", 5]], "registered exceptions")
        else:
            need(not order and not calls["differences"], "reverse call table")
        steps = histories(0, body, {"sites": regions}, roles, original, "r15")
        need([s["paths"] for s in steps] == [s["paths"] for s in history], "cleanup routes")
        report[label] = dict(sha256=sha(body), bytes=len(body), instructions=len(code),
                             equal_at_same_offset=sum(a == b for a, b in zip(body, raw)),
                             order_differences=order, calls=calls, history=steps)
    return report


def controls(target, data):
    # Mutate scratch copies of the alternate compiler result only.
    import copy

    def rejected(name, invalid, why):
        try:
            compare(target, invalid)
        except ValueError as exc:
            need(why in str(exc), f"{name} raised {exc}")
            print(f"rejected {name} ({why})")
        else:
            raise ValueError(f"accepted {name}")

    for label, offset, was, now, why in (
        ("exception save", 0x1EA4, 0xC7, 0xC6, "save exception"),
        ("replacement slot", 0x1EAD, 0, 8, "overlapping store"),
        ("resume register", 0x1ED9, 0xFF, 0xF7, "resume exception"),
    ):
        sample = copy.deepcopy(data)
        code = bytearray.fromhex(sample[1][0])
        need(code[offset] == was, label + " input")
        code[offset] = now
        sample[1][0] = code.hex()
        rejected(label, sample, why)
    sample = copy.deepcopy(data)
    region, = [r for r in sample[1][2] if r[0] <= 3136 + 5 < r[0] + r[1]]
    need(region[3] == 0 and region[2] != 0, "deallocation coverage")
    region[3] = 1
    rejected("deallocation action", sample, "reverse call table")


def manifest():
    files = [
        "README.md", "compare.py", "compiler.json", "functions.tsv", "layout.json", "layout.md",
        "layout_backend.py", "layout_build.py", "layout_check.py", "layout_owners.py", "layout_refs.py",
        "layout_schedule.py", "offline.log", "operands.tsv", "records.json",
    ]
    manifest = "".join(f"{sha((HERE / name).read_bytes())}  {name}\n" for name in files)
    need((HERE / "MANIFEST.sha256").read_bytes() == manifest.encode(), "evidence manifest")


def packet():
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    args = parser.parse_args()
    manifest()
    data = json.loads((HERE / "compiler.json").read_bytes())
    if args.rebuild:
        for _ in range(2):
            need(encode(compile_pair()) == encode(data), "fresh compiler results")
        print("two fresh builds of each selector matched the compiler records")
    target = v.uc.load_target()
    report = compare(target, data)
    need(encode(report) == (HERE / "records.json").read_bytes(), "comparison report")
    for key in ("nth_back", "reverse"):
        row = report[key]
        print(key, row["bytes"], "bytes,", row["instructions"], "instructions,",
              row["calls"]["matching"], "of 170 classifications,",
              len(row["order_differences"]), "call order differences")
    print("both builds: six history replacements, normal and exceptional, 15 cleanup routes")
    controls(target, data)


if __name__ == "__main__":
    packet()
