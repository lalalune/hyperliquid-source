"""Verify Rust Vec drop calls from disjoint normal-path and cleanup references in node #115."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import re
import runpy
import struct
import tempfile

HERE = Path(__file__).resolve().parent
P = runpy.run_path(str(HERE.parent / "RE-002-node115-wave20-alloc-panic-link/rebuild.py"))
L = runpy.run_path(str(HERE.parent / "RE-002-node115-btree-remove-link/rebuild.py"))
W, U, A, C, require, digest = [P[n] for n in ("W", "U", "A", "C", "require", "digest")]
FREE, UNWIND = "_rjem_sdallocx", "_Unwind_Resume"
DROP = "_ZN70_$LT$alloc..vec..Vec$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h"
OTHER = "node115-w20-unattributed-b-5cfcbf0"


def definitions(root, deps):
    sources, rows = W["inputs"](root)
    shapes = {86: [(8, 4), (39, 9), (74, 9), (82, 4)], 94: [(8, 4), (43, 9), (82, 9), (90, 4)]}
    selected = [(window, r, key, raw) for band, window, r, key, raw in rows
                if band == "b" and len(raw) in shapes and
                [(p, k) for p, k, _ in key[1]] == shapes[len(raw)]]
    templates = W["compiler_templates"](deps, {key for _, _, key, _ in selected})
    measured = {}
    for w, r, key, raw in selected:
        name = r["source_symbol"]
        matches = [(fs, b) for n, fs, b in templates[key] if n == name and fs[0][3].startswith(DROP)]
        if not matches:
            continue
        (fields, original), = matches
        require(raw == original and w["dependency"] == "rust-core" and "drop_in_place" in name and
                [f[3] for f in fields[1:]] == [FREE, FREE, UNWIND], "drop body")
        require(all(a == -4 and original[p:p+4] == bytes(4) for p, _, a, _ in fields), "compiler operand")
        require(w["start"] not in measured, "duplicate start")
        measured[w["start"]] = w, name, fields, original
    require(len(measured) == 383 and any(w["id"] == OTHER for w, *_ in measured.values()), "Vec cohort")
    return measured, sources


def callers(frames, body, measured):
    selected = []
    for va, end in sorted(frames.items()):
        if va in measured or not 30 <= end - va <= 65536:
            continue
        raw, i = body(va), -1
        while True:
            i = raw.find(b"\xe8", i + 1)
            if i < 0 or i + 5 > len(raw):
                break
            if va + i + 5 + struct.unpack_from("<i", raw, i + 1)[0] in measured:
                selected.append((va, raw))
                break
    return selected


def argument(seq, index):
    if not index:
        return set()
    op = seq[index-1][2]
    if not op.startswith(("mov ", "lea ")) or not op.endswith(",%rdi"):
        return set()
    result = {op}
    source = op.split()[1].split(",")[0]
    if index >= 2 and op.startswith("mov ") and source.startswith("%r"):
        earlier = seq[index-2][2]
        if earlier.startswith("lea ") and earlier.endswith("," + source):
            result.add(earlier.split(",")[0] + ",%rdi")
    return result


def release(seq, i, va, index, free):
    current, jumped, clear = i + 1, None, None
    for _ in range(14):
        if current >= len(seq):
            break
        pos, b, op = seq[current]
        current += 1
        pc = va + pos
        if op == "xor    %edx,%edx":
            clear = pc
        if op.startswith("ret"):
            break
        if op.startswith("jmp") and jumped is None and b[0] in (0xe9, 0xeb):
            dest = pc + len(b) + int.from_bytes(b[1:], "little", signed=True)
            if dest not in index:
                break
            current, jumped = index[dest], [pc, dest]
        elif op.startswith(("call", "jmp")):
            if clear is not None and b[:2] in (b"\xff\x15", b"\xff\x25") and pc + 6 + struct.unpack("<i", b[2:])[0] == free:
                return dict(clear=clear, jump=jumped, free_pc=pc)
            break


def references(tmp, frames, body, measured, fixed):
    candidates = callers(frames, body, measured)
    refs, weak = defaultdict(list), defaultdict(set)
    seen, helpers = {}, {}
    for va, seq in L["decode"](tmp, candidates):
        index = {va + p: i for i, (p, b, op) in enumerate(seq)}
        direct, indirect = defaultdict(list), defaultdict(list)
        for p, b, op in seq:
            pc = va + p
            if op.startswith("call") and b[0] == 0xe8 and len(b) == 5:
                direct[pc + 5 + struct.unpack("<i", b[1:])[0]].append(pc)
            if op.startswith("call") and b[:2] == b"\xff\x15" and len(b) == 6:
                indirect[pc + 6 + struct.unpack("<i", b[2:])[0]].append(pc)
        if fixed[UNWIND] not in direct or fixed[P["PANIC"]] not in indirect:
            continue
        targets = sorted(measured.keys() & direct.keys())
        if not targets:
            continue
        seen[va] = dict(sha256=digest(body(va)), length=len(body(va)), unwind=direct[fixed[UNWIND]],
                        cleanup=indirect[fixed[P["PANIC"]]], drops={v: direct[v] for v in targets})
        for q, sites in direct.items():
            if q not in frames or q in measured or not 64 <= frames[q] - q <= 2048:
                continue
            for pc in sites:
                release_site = release(seq, index[pc], va, index, fixed[FREE])
                arg = argument(seq, index[pc])
                if not release_site or not arg:
                    continue
                for v in targets:
                    weak[v].add(q)
                    same = {j: sorted(arg & argument(seq, index[j])) for j in direct[v]}
                    same = {j: names for j, names in same.items() if names}
                    if same:
                        helpers[q] = dict(sha256=digest(body(q)), length=len(body(q)))
                        refs[v].append(dict(caller=va, helper=q, call_pc=pc, drops=same, **release_site))
    return refs, weak, seen, helpers


def proposals(measured, refs):
    answer, conflicts = {}, {}
    for v in sorted(measured):
        if measured[v][0]["id"] == OTHER:
            continue
        by_owner = defaultdict(set)
        for edge in refs.get(v, []):
            by_owner[edge["caller"]].add(edge["helper"])
        if not by_owner:
            answer[v] = []
            continue
        values = set.intersection(*by_owner.values())
        if len(values) == 1:
            answer[v] = sorted(values)
        else:
            conflicts[v] = {w: sorted(group) for w, group in by_owner.items()}
            answer[v] = sorted(set.union(*by_owner.values()))
    return answer, conflicts


def finite_helpers(tmp, frames, body, measured):
    # Identify a possible vector/deque load after zero or more callee saves.
    prefix = re.compile(rb"(?:\x41?[\x50-\x57]){0,7}(?:\x48\x83\xec.|\x48\x81\xec....)?"
                        rb"(?:\x48\x89\xf8)?[\x48\x4c]\x8b[\x47\x4f\x57\x5f\x67\x6f\x77\x7f][\x08\x10\x18]", re.S)
    items = [(v, body(v)) for v, end in sorted(frames.items())
             if v not in measured and 96 <= end - v <= 1024 and prefix.match(body(v))]
    accepted, compare_only = [], []
    for va, seq in L["decode"](tmp, items):
        if not any(p < 32 and re.match(r"mov +0x(8|10|18)\(%rdi\),%", op) for p, _, op in seq):
            continue
        if any(p < 64 and op.startswith("test ") for p, _, op in seq):
            accepted.append(va)
        elif any(p < 64 and op.startswith("cmp ") for p, _, op in seq):
            compare_only.append(va)
    return accepted, compare_only, len(items)


def compare(answer, measured, read, fixed, refs, weak, metadata, broad, additional):
    outputs = {}
    choices = sorted(broad + additional)
    for mode in ("linked", "finite"):
        records, archive = [], bytearray()
        weak_misses, strict_misses = [], []
        for va, proposed in answer.items():
            if (mode == "linked") != (len(proposed) == 1):
                continue
            w, name, fields, raw = measured[va]
            helper = fields[0][3]
            candidates = proposed or choices

            def link(v, slot=fixed[FREE]):
                return U["place"](raw, fields, va, {**fixed, helper: v, FREE: slot})

            trials = {link(v): v for v in candidates}
            target = read(w)
            require(len(trials) == len(candidates) and target in trials, "missing match " + w["id"])
            value = trials[target]
            linked = link(value)
            if not proposed and value in additional:
                strict_misses.append(w["id"])
            if weak.get(va) and value not in weak[va]:
                weak_misses.append(dict(id=w["id"], candidates=sorted(weak[va])))
            wrong = next((v for v in candidates if v != value), value + 1)
            invalid, moved = link(wrong), link(value, fixed["memcmp"])
            require(target == linked and digest(target) == w["target_body_sha256"] and
                    target not in (invalid, moved), "comparison or control")
            records.append(dict(id=w["id"], source_symbol=name, source_sha256=digest(raw), dependency=w["dependency"],
                                fields=fields, helper=helper, binding=value, references=refs.get(va, []),
                                candidate_count=len(candidates), before_raw_equal_bytes=sum(a == b for a, b in zip(raw, target)),
                                wrong_binding=wrong, wrong_binding_mismatches=sum(a != b for a, b in zip(invalid, target)),
                                wrong_free_mismatches=sum(a != b for a, b in zip(moved, target)),
                                offset=len(archive), length=len(linked), sha256=digest(linked)))
            archive.extend(linked)
        report = dict(target_sha256=A["TARGET"], mode=mode, records=records, bytes=len(archive),
                      linked_sha256=digest(archive), raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records),
                      weak_rule_misses=weak_misses, test_only_misses=strict_misses)
        if mode == "linked":
            report.update(metadata)
        else:
            report.update(witness_report_sha256=digest(outputs["linked-comparison.json"]),
                          test_helpers=broad, compare_helpers=additional)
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
        refs, weak, seen, helpers = references(Path(tmp), frames, body, measured, fixed)
        answer, conflicts = proposals(measured, refs)
        broad, additional, screened = finite_helpers(Path(tmp), frames, body, measured)
    require(len(answer) == 382 and sum(len(c) == 1 for c in answer.values()) == 209 and
            measured.keys().isdisjoint(seen) and measured.keys().isdisjoint(helpers), "independent cohort")
    metadata = dict(inputs=inputs, fixed_bindings=fixed, allocator_helpers=allocator, wrapper_sha256=digest(wrapper),
                    anchors=resolver.used, owner_witnesses=seen, helper_extents=helpers, conflicts=conflicts,
                    finite_screened=screened, excluded=OTHER)
    return compare(answer, measured, read, fixed, refs, weak, metadata, broad, additional)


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
