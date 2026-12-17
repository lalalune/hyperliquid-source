"""Reconstruct Rust vector element destructor calls using separately decoded loops in node #115."""
import argparse
from bisect import bisect_left
from collections import defaultdict
import json
from pathlib import Path
import re
import runpy
import struct
import tempfile

HERE = Path(__file__).resolve().parent
Q = runpy.run_path(str(HERE.parent / "RE-002-node115-wave20-vec-cleanup-link/rebuild.py"))
W, P, U, A, C, L, require, digest = [Q[n] for n in ("W", "P", "U", "A", "C", "L", "require", "digest")]
FREE, UNWIND, PANIC = Q["FREE"], Q["UNWIND"], P["PANIC"]
OTHER = "node115-w20-unattributed-b-5cfc9c0"


def definitions(root, deps):
    sources, rows = W["inputs"](root)
    shapes = {116: [46, 93, 106, 112], 172: [46, 88, 126, 154, 162, 168],
              192: [46, 92, 142, 174, 182, 188]}
    selected = [(window, r, key, raw) for band, window, r, key, raw in rows
                if band == "b" and len(raw) in shapes and
                [p for p, _, _ in key[1]] == shapes[len(raw)]]
    templates = W["compiler_templates"](deps, {key for _, _, key, _ in selected})
    measured = {}
    for w, r, key, raw in selected:
        name = r["source_symbol"]
        options = [(fs, b) for n, fs, b in templates[key] if n == name]
        if not options:
            continue
        (fields, code), = options
        helper = fields[0][3]
        if not ("drop_in_place" in helper or "BTreeMap" in helper):
            continue
        roles = [(helper, 4), (helper, 4), (UNWIND, 4), (PANIC, 9)]
        if len(raw) != 116:
            roles.insert(1, (FREE, 9))
            roles.insert(3, (FREE, 9))
        require(raw == code and [(n, k) for _, k, _, n in fields] == roles, "compiler section")
        require(w["dependency"] == ("rust-alloc" if len(raw) == 116 else "rust-core") and
                all(a == -4 and code[p:p+4] == bytes(4) for p, _, a, _ in fields), "compiler operand")
        require(w["start"] not in measured, "duplicate")
        measured[w["start"]] = w, name, fields, code
    require(len(measured) == 275 and any(w["id"] == OTHER for w, *_ in measured.values()), "loop cohort")
    return measured, sources


def stride(seq, i):
    if i < 4 or i + 2 >= len(seq):
        return None
    ops = [op for _, _, op in seq[i-4:i+3]]
    if not (ops[0].startswith("cmp    $0x1,") and ops[1].startswith("je ") and ops[3].startswith("dec ")
            and ops[4].startswith("call ") and ops[5].startswith("mov ") and ops[6].startswith("jmp ")):
        return None
    m = re.fullmatch(r"lea +0x([0-9a-f]+)\(%rdi\),(%\w+)", ops[2])
    if not m or ops[5].split()[1] != m[2] + ",%rdi":
        return None
    return int(m[1], 16)


def witness_scan(tmp, frames, body, measured):
    items = [(v, code) for v, (_, _, _, code) in sorted(measured.items())]
    steps = {}
    for va, seq in L["decode"](tmp, items):
        i, = [i for i, (off, _, _) in enumerate(seq) if off == 45]
        steps[va] = stride(seq, i)
    require(all(steps.values()), "compiler element stride")
    screened = []
    for va, end in sorted(frames.items()):
        if va in measured:
            continue
        code = body(va)
        off = -1
        while True:
            off = code.find(b"\xe8", off + 1)
            if off < 0:
                break
            if off < 7 or off + 10 >= len(code) or code[off+8] not in (0xeb, 0xe9):
                continue
            if code[off-2] == 255 and code[off-3] in (0x48, 0x49) and code[off-1] & 0xf8 == 0xc8:
                screened.append((va, code))
                break
    return steps, screened


def references(tmp, frames, body, measured, fixed):
    steps, items = witness_scan(tmp, frames, body, measured)
    owners, helpers = {}, {}
    by_step, local = defaultdict(set), defaultdict(set)
    for va, seq in L["decode"](tmp, items):
        direct, indirect = defaultdict(list), defaultdict(list)
        loops = []
        for i, (off, b, op) in enumerate(seq):
            if not op.startswith("call"):
                continue
            pc = va + off
            if b[0] == 0xe8 and len(b) == 5:
                callee = pc + 5 + struct.unpack_from("<i", b, 1)[0]
                direct[callee].append(pc)
                step = stride(seq, i)
                if step in steps.values() and callee in frames and callee not in measured:
                    loops.append((pc, step, callee))
            if b[:2] == b"\xff\x15" and len(b) == 6:
                slot = pc + 6 + struct.unpack_from("<i", b, 2)[0]
                indirect[slot].append(pc)
        for pc, step, callee in loops:
            if callee not in helpers:
                helpers[callee] = dict(va=va, pc=pc, stride=step, owner_sha256=digest(body(va)),
                                       length=len(body(callee)), sha256=digest(body(callee)))
            by_step[step].add(callee)
        if not (loops and fixed[UNWIND] in direct and fixed[PANIC] in indirect and fixed[FREE] in indirect):
            continue
        hits = sorted(direct.keys() & measured.keys())
        if hits:
            owners[va] = dict(sha256=digest(body(va)), length=len(body(va)), unwind=direct[fixed[UNWIND]],
                              free=indirect[fixed[FREE]], cleanup=indirect[fixed[PANIC]], loops=loops,
                              calls={v: direct[v] for v in hits})
            for v in hits:
                local[v].add(va)
    require(measured.keys().isdisjoint(owners) and measured.keys().isdisjoint(helpers), "witness overlap")
    return steps, owners, helpers, by_step, local, len(items)


def nearby(tmp, frames, body, measured, helpers, fixed):
    slots = {fixed[FREE], fixed[PANIC]}
    anchors = sorted(helpers)
    items = []
    for va, end in sorted(frames.items()):
        if va in measured or not 96 <= end - va <= 2048:
            continue
        i = bisect_left(anchors, va - 32768)
        if i == len(anchors) or anchors[i] > va + 32768:
            continue
        raw = body(va)
        if any(va + m.start() + 6 + struct.unpack_from("<i", raw, m.start() + 2)[0] in slots
               for m in re.finditer(rb"\xff[\x15\x25]", raw) if m.start() + 6 <= len(raw)):
            items.append((va, raw))
    result = []
    for va, seq in L["decode"](tmp, items):
        if any(op.startswith(("call", "jmp")) and b[:2] in (b"\xff\x15", b"\xff\x25") and len(b) == 6 and
               va + p + 6 + struct.unpack_from("<i", b, 2)[0] in slots for p, b, op in seq):
            result.append(va)
    return result


def proposals(measured, steps, owners, by_step, local):
    strict, initial, weak = {}, {}, {}
    for v in sorted(measured):
        if measured[v][0]["id"] == OTHER:
            continue
        weak[v] = sorted({q for va in local[v] for _, _, q in owners[va]["loops"]})
        strict[v] = sorted({q for va in local[v] for _, n, q in owners[va]["loops"] if n == steps[v]})
        initial[v] = sorted(by_step[steps[v]])
    require(len(strict) == 274 and sum(len(s) == 1 for s in strict.values()) == 144, "paired cohort")
    return strict, initial, weak


def compare(measured, steps, local, read, fixed, choices, fallback, metadata):
    strict, initial, weak = choices
    outputs = {}
    for mode in ("linked", "finite"):
        records, archive, misses, negatives = [], bytearray(), [], []
        for va, pair in strict.items():
            if (mode == "linked") != (len(pair) == 1):
                continue
            w, name, fields, raw = measured[va]
            helper = fields[0][3]
            proposed = pair if mode == "linked" else initial[va]

            def link(value, cleanup=fixed[PANIC]):
                return U["place"](raw, fields, va, {**fixed, helper: value, PANIC: cleanup})

            trials = {link(v): v for v in proposed}
            target = read(w)
            used_fallback = target not in trials
            if used_fallback:
                require(mode == "finite", "failed independent prediction " + w["id"])
                misses.append(dict(id=w["id"], stride=steps[va], candidates=proposed))
                trials.update({link(v): v for v in fallback})
            require(target in trials, "unmatched " + w["id"])
            value = trials[target]
            if weak[va] and value not in weak[va]:
                negatives.append(dict(id=w["id"], candidates=weak[va]))
            linked = link(value)
            other = next((v for v in proposed if v != value), value + 1)
            invalid, moved = link(other), link(value, fixed["memcmp"])
            require(target == linked and digest(target) == w["target_body_sha256"] and
                    target not in (invalid, moved), "comparison or control")
            records.append(dict(id=w["id"], dependency=w["dependency"], source_symbol=name,
                                source_sha256=digest(raw), fields=fields, stride=steps[va], owners=sorted(local[va]),
                                helper=helper, binding=value, candidate_count=len(trials), fallback=used_fallback,
                                before_raw_equal_bytes=sum(a == b for a, b in zip(raw, target)),
                                wrong_binding=other, wrong_binding_mismatches=sum(a != b for a, b in zip(invalid, target)),
                                wrong_cleanup_mismatches=sum(a != b for a, b in zip(moved, target)),
                                offset=len(archive), length=len(linked), sha256=digest(linked)))
            archive.extend(linked)
        report = dict(target_sha256=A["TARGET"], mode=mode, records=records, bytes=len(archive),
                      raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records), linked_sha256=digest(archive),
                      weak_rule_misses=negatives, stride_pool_misses=misses)
        if mode == "linked":
            report.update(metadata)
        else:
            report.update(witness_report_sha256=digest(outputs["linked-comparison.json"]), fallback_pool=fallback)
        outputs[mode + "-code.bin"] = bytes(archive)
        outputs[mode + "-comparison.json"] = (json.dumps(report, indent=2) + "\n").encode()
    return outputs


def generate(root, deps, cc):
    node = (C["ROOT"] / C["TARGET"]).read_bytes()
    require(digest(node) == A["TARGET"], "node #115")
    measured, inputs = definitions(root, deps)
    wrapper = A["rallocx_wrapper"](deps, cc)
    read, fixed, allocator = A["index_node"](node, wrapper)
    anchors = U["anchor_table"](*(json.loads((U[k] / "census.json").read_bytes()) for k in ("STD", "THIN")))
    resolver = U["Resolver"](node, anchors, read, fixed[UNWIND])
    fixed[P["PANIC"]], = resolver.slots[resolver.verify_anchor(P["PANIC"])]
    text, = [s for s in C["sections"](node) if s["name"] == ".text"]
    shift = text["offset"] - text["address"]
    frames = {f["start"]: f["end"] for f in C["fde_extents"](node)[1] if f["section"] == ".text"}
    require(all(frames[v] == w["end"] for v, (w, *_) in measured.items()), "FDE extent")

    def body(va):
        return node[va + shift:frames[va] + shift]

    with tempfile.TemporaryDirectory() as tmp:
        steps, owners, helpers, by_step, local, scanned = references(Path(tmp), frames, body, measured, fixed)
        choices = proposals(measured, steps, owners, by_step, local)
        fallback = nearby(Path(tmp), frames, body, measured, helpers, fixed)
    metadata = dict(inputs=inputs, fixed_bindings=fixed, allocator_helpers=allocator, wrapper_sha256=digest(wrapper),
                    anchors=resolver.used, owner_witnesses=owners, helper_extents=helpers, excluded=OTHER,
                    stride_pools={k: sorted(v) for k, v in sorted(by_step.items())}, screened=scanned)
    return compare(measured, steps, local, read, fixed, choices, fallback, metadata)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deps", type=Path)
    parser.add_argument("--evidence-root", type=Path, default=HERE.parent)
    parser.add_argument("--cc", default="gcc")
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    root = args.evidence_root.resolve()
    with tempfile.TemporaryDirectory() as tmp:
        deps = args.deps or W["build"](root / W["CENSUS"].format("b") / "harness", Path(tmp))
        outputs = generate(root, deps.resolve(), args.cc)
    for name, blob in outputs.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(blob)
        else:
            require((HERE / name).read_bytes() == blob, name + " differs")
        print(digest(blob), name)


if __name__ == "__main__":
    main()
