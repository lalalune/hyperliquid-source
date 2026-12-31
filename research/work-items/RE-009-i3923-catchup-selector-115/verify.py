"""Offline structural comparison for the catch-up selector. No identity claim."""
import argparse

import hashlib
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uc

VA, END = 0x2D25620, 0x2D275C3
CALLER = 0x2D24ED9
STEPS = (0x2666C80, 0x2666CD0)
TREE = 0x239A3D0
NATIVE = {0x2BB37C0: "raw", 0x22ED1F0: "save", 0x452AAB0: "link", 0x2C7D760: "visor",
          TREE: "back", STEPS[0]: "step", STEPS[1]: "step", 0x2DD1B80: "split", 0x2DD0B50: "split"}
COMPILED = {"3raw17h": "raw", "4save17h": "save", "11link_digest17h": "link",
            "5visor17h": "visor", "btree..map..Iter": "back", "6engine4step17h": "step", "6l1iter": "step",
            "9split_off17h": "split"}
ORDER = ["raw", *(["back"] * 5), *(["step"] * 45), "split", "save", "link", "visor",
         *(["back"] * 4), *(["step"] * 46), "split"]


def require(ok, label):
    if not ok:
        raise ValueError(label)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def unpack(objects):
    return {name: (bytes.fromhex(rec["body"]), rec["fields"]) for name, rec in objects.items()}


def decode(body, start):
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    instructions = list(decoder.disasm(body, start))
    require(sum(i.size for i in instructions) == len(body), "incomplete decode")
    return instructions


def analyze(body, fields=None):
    native = fields is None
    base = VA if native else 0
    instructions = decode(body, base)
    offsets = {i.address for i in instructions}
    calls, selected, groups = [], [], []
    reloc = {}
    if not native:
        end = 0
        for at, kind, add, symbol in fields:
            require(end <= at <= len(body) - 4 and body[at:at + 4] == bytes(4), "object field")
            require(kind in (2, 4, 9) and add == -4, "object relocation")
            reloc[at] = (kind, symbol)
            end = at + 4
    for j, ins in enumerate(instructions):
        if ins.mnemonic != "call":
            continue
        calls.append(ins.address)
        if ins.bytes[0] != 0xe8:
            continue
        pc = ins.address
        if native:
            destination = int(ins.op_str, 16)
            role = NATIVE.get(destination)
        else:
            require(pc + 1 in reloc and reloc[pc + 1][0] == 4, "direct call relocation")
            destination = reloc[pc + 1][1]
            roles = [v for k, v in COMPILED.items() if k in destination]
            require(len(roles) <= 1, "ambiguous call")
            role = roles[0] if roles else None
        if not role:
            continue
        selected.append((pc, role, destination))
        if role != "step":
            continue
        before, test, branch = instructions[j - 1], instructions[j + 1], instructions[j + 2]
        require((before.mnemonic, before.op_str) == ("mov", "rdi, rsp"), "iterator argument")
        require((test.mnemonic, test.op_str) == ("test", "rax, rax") and branch.mnemonic == "je", "missing exit")
        exit_pc = int(branch.op_str, 16)
        require(exit_pc in offsets and exit_pc > pc, "invalid exit")
        if not groups or groups[-1]["destination"] != destination:
            groups.append(dict(destination=destination, first=pc, exit=exit_pc, jumps=[]))
        group = groups[-1]
        require(group["exit"] == exit_pc, "split missing exit")
        group["last"] = pc
        group["jumps"].append(branch.size)
    runs = []
    for pc, role, dest in selected:
        if runs and runs[-1]["role"] == role and runs[-1]["destination"] == dest:
            runs[-1]["count"] += 1
        else:
            runs.append(dict(pc=pc, role=role, destination=dest, count=1))
    for group in groups:
        group["count"] = len(group["jumps"])
        group["near"] = group["jumps"].count(6)
        group["short"] = group["jumps"].count(2)
        require(group["near"] + group["short"] == group["count"], "branch width")
        del group["jumps"]
    return dict(size=len(body), sha256=sha(body), instructions=len(instructions), calls=len(calls),
                selected=runs, iterators=groups)


def validate(report, native):
    require([r["role"] for r in report["selected"] for _ in range(r["count"])] == ORDER, "effect order")
    groups = report["iterators"]
    require([g["count"] for g in groups] == [45, 46], "history split")
    if native:
        require([g["destination"] for g in groups] == list(STEPS), "history targets")
        require([g["exit"] for g in groups] == [0x2D262AC, 0x2D2701C], "history exits")
        require([r["destination"] for r in report["selected"] if r["role"] == "split"]
                == [0x2DD1B80, 0x2DD0B50], "history split callees")


def helper_checks(target, functions, compiled):
    results = []
    trees = [r for r in compiled["selected"] if r["role"] == "back"]
    require([r["count"] for r in trees] == [5, 4] and trees[0]["destination"] != trees[1]["destination"],
            "iterator specializations")
    for group, start, tree in zip(compiled["iterators"], STEPS, trees, strict=True):
        body, fields = functions[group["destination"]]
        require(len(body) == target.fdes[start]["end"] - start == 74, "iterator extent")
        require(len(fields) == 1 and fields[0][:3] == [5, 4, -4] and "btree..map..Iter" in fields[0][3],
                "iterator edge")
        require(body[5:9] == bytes(4), "iterator placeholder")
        require(fields[0][3] == tree["destination"] and "9next_back17h" in fields[0][3],
                "iterator specialization")
        placed = body[:5] + struct.pack("<i", TREE - start - 9) + body[9:]
        require(placed == target.body(start, 74), "iterator bytes")
        results.append(dict(start=start, body_sha256=sha(body), placed_sha256=sha(placed)))
    return results


DROP = 0x2E02160
RESUME = 0x63F0A50
WAVE = ROOT / "research/work-items/RE-009-i3923-abci-relocations-wave3"
EDGE = ROOT / "research/work-items/RE-009-node115-abci-execution-edges"
OPTION = "option..Option$LT$end_root..Payload"
PAYLOAD = "drop_in_place$LT$end_root..Payload"


def place_drop(body, fields, prior):
    """Resolve both uses from the previously placed call, before checking the node."""
    require(len(body) == len(prior) == 59, "drop extent")
    require(fields == [[28, 9, -4, "_rjem_sdallocx"], [53, 9, -4, "_rjem_sdallocx"]], "drop relocations")
    require(body[26:28] == b"\xff\x15" and body[51:53] == b"\xff\x25", "allocator call and jump")
    require(body[28:32] == body[53:57] == bytes(4), "allocator placeholders")
    require(body[:28] == prior[:28] and body[32:] == prior[32:], "previous placement")
    slot = DROP + 32 + struct.unpack_from("<i", prior, 28)[0]
    require(slot == 0x64DF4A0, "allocator slot")
    placed = bytearray(body)
    for off, _, add, _ in fields:
        struct.pack_into("<i", placed, off, slot + add - (DROP + off))
    return bytes(placed)


def drop_record(functions):
    name, = [key for key in functions if OPTION in key]
    body, fields = functions[name]
    reference = (EDGE / "bodies.bin").read_bytes()[1096:1155]
    require(sha(reference) == "814bea9a1b682568fa225324b1239b04a6e0bfa43d8f07bd8084b218d1f1a609"
            and body == reference, "original drop object")
    wave = json.loads((WAVE / "comparison.json").read_bytes())["records"][130]
    require(wave["start"] == DROP and wave["end"] == DROP + len(body)
            and wave["relocations"] == [dict(offset=53, width=4, kind=9, addend=-4)], "wave 3 fields")
    pos = wave["source_offset"]
    prior = (WAVE / "placed.bin").read_bytes()[pos:pos + len(body)]
    require(sha(prior) == wave["source_body_sha256"], "wave 3 digest")
    placed = place_drop(body, fields, prior)
    return placed, dict(start=DROP, end=DROP + len(body), symbol=name, slot=0x64DF4A0,
                        source_body_sha256=sha(body), placed_sha256=sha(placed),
                        raw_equal=sum(x == y for x, y in zip(body, placed)),
                        prior_equal=sum(x == y for x, y in zip(prior, placed)))


def cleanup(body, fields=None):
    """Identify every payload-drop and resume pair, including the exception argument transfer."""
    base = VA if fields is None else 0
    code = decode(body, base)
    refs = {off: (kind, symbol) for off, kind, _, symbol in fields or []}
    drops, resumes = [], []
    for i, ins in enumerate(code):
        if ins.mnemonic != "call" or ins.bytes[0] != 0xe8:
            continue
        if fields is None:
            dest = int(ins.op_str, 16)
            drop, resume = dest == DROP, dest == RESUME
        else:
            kind, symbol = refs[ins.address + 1]
            require(kind == 4, "cleanup call relocation")
            drop, resume = OPTION in symbol or PAYLOAD in symbol, symbol == "_Unwind_Resume"
        if drop:
            require(i > 0 and i + 2 < len(code), "cleanup bounds")
            arg, move = code[i - 1], code[i + 1]
            require(arg.mnemonic == "lea" and arg.op_str.startswith("rdi, [rsp + "), "payload slot")
            require((move.mnemonic, move.op_str) == ("mov", "rdi, r12"), "exception transfer")
            drops.append(dict(call=ins.address, slot=arg.op_str, resume=code[i + 2].address))
        if resume:
            resumes.append(ins.address)
    require(bool(drops) and [x["resume"] for x in drops] == resumes, "unpaired resume")
    require(len({x["slot"] for x in drops}) == 1, "inconsistent payload slot")
    return drops


def replacements(target, body, fields, sites, inner=False):
    """Compare producer-relative qwords on normal return and LSDA cleanup."""
    import importlib.util

    path = HERE.parent / "RE-009-i3923-pair23-B-history-unwind/verify.py"
    spec = importlib.util.spec_from_file_location("history_unwind", path)
    u = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(u)
    native = u.proof(VA, u.decode(VA, target.body(VA, END - VA)), target.frame(VA))
    ins = u.decode(0, body)
    calls = {at - 1: name for at, kind, add, name in fields
             if kind == 4 and add == -4 and at - 1 in ins and ins[at - 1].bytes[0] == 0xe8}
    producers = [(pc, name) for pc, name in calls.items()
                 if "9from_iter17h" in name or "9split_off17h" in name]
    destructor = "BTreeMap" if inner else "drop_in_place$LT$end_root..l1_map..L1Map"
    drops = [(pc, name) for pc, name in calls.items()
             if "10dying_next17h" in name or (destructor in name and (not inner or "4drop17h" in name))]
    require(len(native) == len(producers) == len(drops) == 6, "replacement count")
    rows = []
    for rec, (prod, source), (call, dest) in zip(native, producers, drops, strict=True):
        kind, off = rec["kind"], int(rec["map_offset"], 16)
        marker = {"collect": "vec..spec_from_iter", "promote": "btree..map..BTreeMap",
                  "split": "end_root..Split"}[kind]
        owner = "Raw" if off == 0x400 else "Linked"
        require(marker in source and prod < call, "replacement producer")
        if kind == "split":
            if inner:
                require("btree..map..BTreeMap" in dest and "Drop$GT$4drop17h" in dest, "tree destructor")
            else:
                require("drop_in_place" in dest and f"end_root..{owner}$GT$" in dest, "split destructor")
        else:
            require("IntoIter" in dest and "10dying_next17h" in dest, "drain iterator")
        rows.append((off, kind, prod, source, call, dest))

    states = u.trace(0, ins, rows)
    records = []
    for rec, (off, kind, prod, _, call, _) in zip(native, rows, strict=True):
        args, before = states[prod], states[call]
        require(args["rdi"][0] == "stack" and before["rsp"] == ("stack", 0), "stack origins")
        state = u.transfer(ins[call], before, {})
        if kind == "split":
            require(args["rsi"] == ("ctx", off) and before["rdi"] == ("ctx", off + (8 if inner else 0)),
                    "split drop argument")
        else:
            # An unresolved ET_REL call does not carry the node's dying_next VA.
            # Kill the output and iterator scratch before following either exit.
            for reg, width in (("rdi", 48), ("rsi", 72)):
                space, base = before[reg]
                require(space == "stack", "drain scratch")
                for at in range(base, base + width, 8):
                    state.pop(at, None)
        pad = u.landing(0, {"sites": sites}, ins[call])
        require(pad in ins and (ins[pad].mnemonic, ins[pad].op_str) == ("mov", "r12, rax"),
                "cleanup entry")
        expected = {off + n * 8: word.replace(rec["producer"], hex(prod)) if isinstance(word, str) else word
                    for n, word in enumerate(rec["words"])}
        paths = {}
        for route, start in (("normal", call + ins[call].size), ("cleanup", pad)):
            writes, pc, current = {}, start, state
            paths[route] = []
            for _ in range(16):
                i = ins[pc]
                paths[route].append(pc)
                if route == "normal" and kind != "split" and len(paths[route]) <= 2:
                    if pc == start:
                        require(i.mnemonic == "cmp" and u.pointer(i, i.operands[0], current) == before["rdi"]
                                and i.operands[1].imm == 0, "drain result")
                    else:
                        require(i.mnemonic == "jne" and i.operands[0].imm < call, "drain loop")
                else:
                    require(i.mnemonic in ("mov", "movabs", "movups", "movaps"), "install instruction")
                current = u.transfer(i, current, {}, writes)
                pc += i.size
                if len(writes) >= 4:
                    break
            require(writes == expected, "replacement words")
        records.append(dict(kind=kind, map_offset=off, producer=prod, output=args["rdi"][1], old_drop=call,
                            pad=pad, target_drop=rec["old_drop"], target_pad=rec["pad"],
                            words=[expected[off + j * 8] for j in range(4)], **paths))
    require(len({r["pad"] for r in records}) == 6, "distinct cleanup pads")
    return records


def report(target, functions, sites):
    placed, drop = drop_record(functions)
    require(target.fdes[DROP]["end"] == DROP + len(placed) and target.body(DROP, len(placed)) == placed,
            "drop target")
    require(target.slots[drop["slot"]] == "0x635de30", "allocator destination")
    require(target.fdes[VA]["end"] == END and target.fdes[VA]["fde"] == 0x119BD3C, "selector FDE")
    caller = target.body(CALLER, 5)
    require(caller[0] == 0xe8 and CALLER + 5 + struct.unpack_from("<i", caller, 1)[0] == VA, "selector caller")
    native = analyze(target.body(VA, END - VA))
    validate(native, True)
    name, = [k for k in functions if "8selector17h" in k]
    body, fields = functions[name]
    compiled = analyze(body, fields)
    validate(compiled, False)
    native["cleanup"] = cleanup(target.body(VA, END - VA))
    compiled["cleanup"] = cleanup(body, fields)
    require(len(native["cleanup"]) == len(compiled["cleanup"]) == 5, "cleanup count")
    compiled["replacements"] = replacements(target, body, fields, sites)
    helpers = helper_checks(target, functions, compiled)
    require(len(body) != END - VA, "recheck aligned body")
    return dict(target_sha256=uc.SHA256, start=VA, end=END, caller=CALLER, compiler_symbol=name,
                target=native, compiler=compiled, helpers=helpers, drop=drop, comparison_mode="extent-mismatch",
                aligned_bytes=None), body


def encode(doc):
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode()


def pack(functions, sites=None):
    name, = [k for k in functions if "8selector17h" in k]
    return {k: dict(fields=fields, body=body.hex() if k != name else None, **({"sites": sites} if k == name and sites is not None else {}))
            for k, (body, fields) in functions.items()}


def load_saved():
    doc = json.loads((HERE / "objects.json").read_bytes())
    name, = [k for k in doc if "8selector17h" in k]
    require(doc[name]["body"] is None, "selector stored separately")
    doc[name]["body"] = (HERE / "selector.bin").read_bytes().hex()
    return unpack(doc), doc[name]["sites"]


def signature(functions):
    name, = [k for k in functions if "8selector17h" in k]
    body, fields = functions[name]
    data = analyze(body, fields)
    positions = [off - 1 for off, kind, _, sym in fields if kind == 4 and "L1Map" in sym and "6insert17h" in sym]
    return dict(size=len(body), sha256=sha(body), calls=data["calls"], instructions=data["instructions"],
                steps=[g["count"] for g in data["iterators"]], separate_map_inserts=positions)


def place_tree(target, body, fields, drain):
    start, dest = 0x24738F0, 0x2444FA0
    require(target.fdes[start]["end"] == start + len(body) == start + 139, "tree extent")
    require(fields == [[119, 4, -4, drain]] and "10dying_next17h" in drain, "tree drain")
    require(body[118:123] == b"\xe8" + bytes(4), "tree call")
    placed = body[:119] + struct.pack("<i", dest - start - 123) + body[123:]
    require(placed == target.body(start, len(body)), "tree placement")
    return sha(placed)


def inline_control(build, reference):
    # Recover both Rust glue names from the ordinary build before choosing the override.
    original, = [v for k, v in reference.items() if "8selector17h" in k]
    names = sorted(s for _, _, _, s in original[1] if "drop_in_place$LT$end_root..l1_map..L1Map" in s)
    require(len(set(names)) == len(names) == 2, "map drop symbols")
    thread, = {sym for _, _, _, sym in original[1] if "thread5Inner" in sym and "drop_slow" in sym}
    functions, sites = build.compile_with_sites(names, inspect_thread=thread)
    body, fields = next(v for k, v in functions.items() if "8selector17h" in k)
    target = uc.load_target()
    data = analyze(body, fields)
    validate(data, False)
    require([g["near"] for g in data["iterators"]] == [45, 46], "long history branches")
    helper_checks(target, functions, data)
    rows = replacements(target, body, fields, sites, inner=True)
    calls = {at - 1: sym for at, kind, _, sym in fields if kind == 4}
    for offset in (0, 3):
        collect, promote, split = rows[offset:offset + 3]
        drain = calls[collect["old_drop"]]
        require(calls[promote["old_drop"]] == drain, "drain specialization")
        name = calls[split["old_drop"]]
        split["tree_symbol"] = name
        split["placed_sha256"] = place_tree(target, *functions[name], drain)
    require(rows[2]["tree_symbol"] != rows[5]["tree_symbol"], "tree specializations")
    return dict(**signature(functions), inline_drops=names, thread=thread, iterators=data["iterators"], replacements=rows)


def compare_sites(build, inline):
    import sites

    target = uc.load_target()
    native_rows = target.frame(VA)["sites"]
    native = sites.classify(decode(target.body(VA, END - VA), VA), native_rows)
    require(target.slots[0x64DFE58] == "0x5c98b40", "thread release slot")
    results = {}
    for split in (False, True):
        functions, rows = build.compile_with_sites(inline["inline_drops"], propagate=inline["thread"], split=split)
        (body, fields), = [v for k, v in functions.items() if "8selector17h" in k]
        code = decode(body, 0)
        model = sites.classify(code, rows, fields)
        result = sites.compare(native, model)
        require(len(native_rows) == len(rows) == 27, "call site rows")
        expected = [] if split else [["_rjem_sdallocx", 2], ["_rjem_sdallocx", 5]]
        require([item[:2] for item in result["differences"]] == expected, "call site changes")
        result.update(size=len(body), instructions=len(code), sha256=sha(body), rows=len(rows))
        results["separate" if split else "shared"] = result
    return results


def spawn_call(body, fields):
    """Resolve the one selector call to std thread lifecycle, not any similar body in the build."""
    (offset, kind, add, symbol), = [r for r in fields if "9lifecycle15spawn_unchecked17h" in r[3]]
    pc = offset - 1
    code = {i.address: i for i in decode(body, 0)}
    require((kind, add) == (4, -4) and pc in code and code[pc].mnemonic == "call"
            and code[pc].bytes == b"\xe8" + bytes(4), "spawn relocation")
    return pc, symbol


def spawn_controls(control, reference):
    from thread_probe import MAINT, compile_thread

    prior, = [r for r in json.loads((MAINT.parent / "compiled.json").read_bytes())["records"]
              if r["start"] == 0x2D46820]
    start = prior["start"]
    expected = (MAINT.parent / "bodies.bin").read_bytes()[:1894]
    target = uc.load_target()
    call = target.body(VA + 0x1C4C, 5)
    require(call[0] == 0xe8 and VA + 0x1C51 + struct.unpack_from("<i", call, 1)[0] == start,
            "node spawn call")
    require(target.fdes[start]["end"] == start + len(expected) and prior["source_offset"] == 0
            and prior["source_length"] == 1894 and sha(expected) == prior["source_body_sha256"]
            and sha(target.body(start, 1894)) == prior["target_body_sha256"], "spawn reference")
    shape = [[r["offset"], r["kind"], r["addend"]] for r in prior["relocations"]]
    _, fields = next(v for k, v in reference.items() if "8selector17h" in k)
    trees = {s for _, _, _, s in fields if "btree..map..Iter" in s and "9next_back17h" in s}
    require(len(trees) == 2, "thread build iterators")
    results = {}
    for bridge in (False, True):
        functions = compile_thread(control, trees, bridge)
        (body, fields), = [v for k, v in functions.items() if "8selector17h" in k]
        pc, called = spawn_call(body, fields)
        # Both builds must contain the reference. Only the launcher build should call it.
        match, = [k for k, (data, _) in functions.items() if data == expected]
        require((called == match) == bridge, "spawn specialization")
        require([r[:3] for r in functions[match][1]] == shape, "spawn relocation shape")
        callee, refs = functions[called]
        results["launcher" if bridge else "direct"] = dict(
            selector_sha256=sha(body), selector_size=len(body), call_offset=pc,
            called=called, called_sha256=sha(callee), called_size=len(callee),
            called_relocations=len(refs), reference_symbol=match)
    return results


def controls(build, reference):
    answer = {}
    for name, settings in [("bare", {"optional": False}), ("outlined", {"inline": False}), ("short", {"keep": 49}), ("swapped", {"raw": 4, "linked": 5})]:
        functions = build.compile_case(**settings)
        summary = signature(functions)
        symbol, = [k for k in functions if "8selector17h" in k]
        compiled = analyze(*functions[symbol])
        if name == "bare":
            validate(compiled, False)
            summary["cleanup"] = cleanup(*functions[symbol])
            require(len(summary["cleanup"]) == 1, "bare payload control")
        elif name == "outlined":
            validate(compiled, False)
            require(len(summary["separate_map_inserts"]) == 2, "outlined insert control")
        else:
            try:
                validate(compiled, False)
            except ValueError as exc:
                require(str(exc) == "effect order", "unexpected rejection")
            else:
                raise ValueError("wrong retention accepted")
        answer[name] = summary
    answer["inline_drop"] = inline_control(build, reference)
    answer["call_sites"] = compare_sites(build, answer["inline_drop"])
    answer["thread"] = spawn_controls(answer["inline_drop"], reference)
    return answer


def copy_sites(code):
    # Both ring and tree arms form the Option<V> payload destination at rsp+1.
    # Check the two common 32-byte copies before the replacement stores.
    slots = [i.address for i in code if (i.mnemonic, i.op_str) == ("lea", "rcx, [rsp + 1]")]
    pattern = ["xmm0, xmmword ptr [rax]", "xmm1, xmmword ptr [rax + 0x10]",
               "xmmword ptr [rcx + 0x10], xmm1", "xmmword ptr [rcx], xmm0"]
    copies = [code[j].address for j in range(len(code) - 3)
              if all(i.mnemonic == "movups" and i.op_str == op for i, op in zip(code[j:j + 4], pattern))]
    require(len(slots) == 4 and len(copies) == 2, "occupied value copies")
    return dict(slots=slots, copies=copies)


def natural_record(target, functions):
    (body, fields), = [v for k, v in functions.items() if "8selector17h" in k]
    require(len(body) == END - VA, "natural selector extent")
    compiled = analyze(body, fields)
    validate(compiled, False)
    require([g["near"] for g in compiled["iterators"]] == [45, 46], "natural branches")
    helpers = helper_checks(target, functions, compiled)
    raw = target.body(VA, END - VA)
    equal = sum(a == b for a, b in zip(body, raw, strict=True))
    require(equal < len(body), "recheck selector identity")
    return dict(compiler=compiled, helpers=helpers, target_sha256=sha(raw), raw_equal_bytes=equal,
                target_copies=copy_sites(decode(raw, VA)), compiler_copies=copy_sites(decode(body, 0)),
                comparison_mode="offset-aligned", objects=pack(functions)), body


def natural_build(build, control):
    options = dict(propagate=control["thread"], split=True, natural=True)
    names = control["inline_drops"]
    functions = build.compile_case(inline_drops=names, **options)
    require(functions == build.compile_case(inline_drops=names, **options), "natural rebuild")
    short = build.compile_case(inline_drops=names, keep=49, **options)
    return functions, signature(short)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--stdout", action="store_true")
    args = parser.parse_args()
    if args.rebuild:
        import build
        functions, sites = build.compile_with_sites()
        require((functions, sites) == build.compile_with_sites(), "nondeterministic objects")
        variants = controls(build, functions)
        natural, variants["natural_short"] = natural_build(build, variants["inline_drop"])
    else:
        functions, sites = load_saved()
        variants = json.loads((HERE / "controls.json").read_bytes())
        objects = json.loads((HERE / "natural.json").read_bytes())["objects"]
        key, = [k for k in objects if "8selector17h" in k]
        require(objects[key]["body"] is None, "natural body stored separately")
        objects[key]["body"] = (HERE / "nth_back.bin").read_bytes().hex()
        natural = unpack(objects)
    require(variants["natural_short"]["steps"] == [44, 45], "natural rank control")
    measured, aligned = natural_record(uc.load_target(), natural)
    require(not signature(functions)["separate_map_inserts"], "out-of-line map insert")
    doc, body = report(uc.load_target(), functions, sites)
    files = {"natural.json": encode(measured), "nth_back.bin": aligned, "selector.bin": body, "drop.bin": drop_record(functions)[0], "objects.json": encode(pack(functions, sites)), "records.json": encode(doc),
             "controls.json": encode(variants)}
    if args.stdout:
        require(args.rebuild, "rebuild required")
        print(json.dumps({name: raw.hex() for name, raw in files.items()}, sort_keys=True))
        return
    for name, data in files.items():
        require(data == (HERE / name).read_bytes(), "changed " + name)
    print("nth_back: 8099 bytes, raw equal", measured["raw_equal_bytes"], "without masks")
    print(f"0x{VA:x}: {len(body)} vs {END-VA} bytes, 45 + 46 iterator calls, two 74-byte helpers, five cleanup pairs, 59/59 drop bytes, extent mismatch")


if __name__ == "__main__":
    main()
