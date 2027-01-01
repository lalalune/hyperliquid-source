"""Predict Rust bcmp and VecDeque drop calls, and test Arc release helper candidates."""
import argparse
import json
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
Q = runpy.run_path(str(HERE.parent / "RE-002-node115-wave20-vec-cleanup-link/rebuild.py"))
W, P, U, A, C, L, require, digest = [Q[n] for n in ("W", "P", "U", "A", "C", "L", "require", "digest")]
FREE, UNWIND, PANIC = Q["FREE"], Q["UNWIND"], P["PANIC"]
OTHER = "node115-w20-unattributed-b-5cfca70"
ARC = "_ZN5alloc4sync16Arc$LT$T$C$A$GT$9drop_slow17h"
DEQUE = "_ZN94_$LT$alloc..collections..vec_deque..VecDeque$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h"


def definitions(root, deps):
    sources, rows = W["inputs"](root)
    selected = [(w, r, key, raw) for b, w, r, key, raw in rows if b == "b" and w["dependency"] == "rust-core"]
    templates = W["compiler_templates"](deps, {key for _, _, key, _ in selected})
    measured = {}
    for w, r, key, raw in selected:
        name = r["source_symbol"]
        matches = [(fs, code) for sym, fs, code in templates[key] if sym == name]
        if not matches:
            continue
        (fields, code), = matches
        names = {f[3] for f in fields}
        if names == {"bcmp"}:
            role, helper = "bcmp", "bcmp"
        elif len(names - {FREE, UNWIND, PANIC}) == 1:
            helper, = names - {FREE, UNWIND, PANIC}
            if not helper.startswith((DEQUE, ARC)):
                continue
            role = "deque" if helper.startswith(DEQUE) else "arc"
        else:
            continue
        require(code == raw and w["start"] not in measured, "source")
        for off, k, add, symbol in fields:
            require(add == -4 and code[off:off+4] == bytes(4) and
                    k == (4 if symbol == UNWIND or symbol.startswith(DEQUE) else 9), "compiler operand")
        measured[w["start"]] = w, name, fields, code, role, helper
    require(sum(t[4] == "bcmp" for t in measured.values()) == 5 and
            sum(t[4] == "deque" for t in measured.values()) == 54 and
            sum(t[4] == "arc" for t in measured.values()) == 55, "cohort")
    return measured, sources


def paired_sections(tmp):
    path = HERE / "arc_pair.rs"
    target = tmp / "pair.o"
    subprocess.run(["rustc", "+1.95.0", "--edition", "2024", "--crate-name", "arc_pair",
                    "--crate-type", "lib", "--emit=obj", "--target", W["TRIPLE"], "-O",
                    "-C", "overflow-checks=yes", "-C", "codegen-units=1", "-o", str(target), str(path)],
                   check=True)
    obj = U["Object"](target.read_bytes())
    answer = {}
    for symbol, i in obj.functions.items():
        if "drop_in_place" not in symbol or "arc_pair.." not in symbol:
            continue
        code = obj.section(i)
        fields = [(p, k, a, ref[0]) for p, k, a, ref in sorted(obj.fields[i])]
        first, second, last, tail, panic = [n for _, _, _, n in fields]
        require(first != second == last and first.startswith(ARC) and second.startswith(ARC)
                and tail == UNWIND and panic == PANIC, "pair source specialization")
        require(len(code) not in answer, "pair duplication")
        answer[len(code)] = symbol, fields, code
    require(answer.keys() == {103, 105}, "pair sizes")
    return answer


def arc_slots(tmp, resolver, frames, body, measured, fixed):
    items = []
    for v, end in sorted(frames.items()):
        if v in measured or not 24 <= end-v <= 2048 or not resolver.slots.get(v):
            continue
        raw = body(v)
        if b"\xf0\x48\xff" in raw or b"\xf0\x49\xff" in raw:
            items.append((v, raw))
    evidence = {}
    for v, seq in L["decode"](tmp, items):
        counts = [v+p for p, b, op in seq if op.startswith("lock decq 0x8(")]
        frees = [v+p for p, b, op in seq if b[:2] in (b"\xff\x15", b"\xff\x25") and
                 len(b) == 6 and v+p+6+struct.unpack_from("<i", b, 2)[0] == fixed[FREE]]
        if counts and frees and min(counts) < max(frees):
            for slot in resolver.slots[v]:
                evidence[slot] = dict(start=v, sha256=digest(body(v)), length=len(body(v)),
                                      decrement=counts, sdallocx=frees)
    require(evidence, "Arc slot candidates")
    return evidence


def compare(measured, read, fixed, refs, weak, arc, broad, paired, metadata):
    proposals = {}
    for va, (w, _, _, _, role, _) in sorted(measured.items()):
        if w["id"] == OTHER:
            continue
        if role == "arc" and len(measured[va][3]) in paired:
            options = sorted((v, w) for v in arc for w in (v-8, v+8) if w in arc)
        elif role == "arc":
            options = sorted(arc)
        elif role == "bcmp":
            options = [fixed["bcmp"]]
        else:
            hits = sorted({r["helper"] for r in refs.get(va, [])})
            options = hits or broad
        proposals[va] = options
    outputs = {}
    for mode in ("linked", "finite"):
        records, archive, misses = [], bytearray(), []
        for va, choices in proposals.items():
            if (mode == "linked") != (len(choices) == 1):
                continue
            w, name, fields, raw, role, helper = measured[va]

            evidence = {}
            if role == "arc" and len(raw) in paired:
                other, operands, code = paired[len(raw)]
                require(raw == code and [x[:3] for x in fields] == [x[:3] for x in operands],
                        "pair byte or relocation mismatch")
                evidence = dict(census_symbol=name, census_fields=fields)
                name, fields, raw = other, operands, code
                helper = [fields[0][3], fields[1][3]]
                role = "arc_pair"

            def link(value):
                bindings = dict(zip(helper, value, strict=True)) if role == "arc_pair" else {helper: value}
                return U["place"](raw, fields, va, {**fixed, **bindings})

            trials = {link(v): v for v in choices}
            target = read(w)
            require(len(trials) == len(choices) and target in trials, "unmatched " + w["id"])
            value = trials[target]
            if role == "arc_pair":
                require(all(link((v, v)) != target for v in arc), "single-slot pairing unexpectedly matched")
                evidence["single_slot_misses"] = len(arc)
            if role == "deque" and weak.get(va) and value not in weak[va]:
                misses.append(dict(id=w["id"], candidates=sorted(weak[va])))
            linked = link(value)
            if len(choices) > 1:
                other = next(v for v in choices if v != value)
            else:
                other = fixed["memcmp"] if role == "bcmp" else value + 1
            invalid = link(other)
            require(linked == target and invalid != target, "unmasked comparison or control")
            records.append(dict(**evidence, id=w["id"], source_symbol=name, source_sha256=digest(raw), dependency=w["dependency"],
                                fields=fields, helper=helper, role=role, binding=value, references=refs.get(va, []),
                                candidate_count=len(choices), before_raw_equal_bytes=sum(a == b for a, b in zip(raw, target)),
                                wrong_binding=other, wrong_binding_mismatches=sum(a != b for a, b in zip(invalid, target)),
                                offset=len(archive), length=len(linked), sha256=digest(linked)))
            archive.extend(linked)
        report = dict(target_sha256=A["TARGET"], mode=mode, records=records, bytes=len(archive),
                      linked_sha256=digest(archive), raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records),
                      weak_rule_misses=misses)
        if mode == "linked":
            report.update(metadata)
        else:
            report.update(witness_report_sha256=digest(outputs["linked-comparison.json"]),
                          deque_candidates=broad, arc_candidates=arc)
        outputs[mode + "-code.bin"] = bytes(archive)
        outputs[mode + "-comparison.json"] = (json.dumps(report, indent=2, sort_keys=True) + "\n").encode()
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
        fixed["bcmp"], = resolver.slots["bcmp"]
        require(fixed["bcmp"] != fixed["memcmp"], "distinct import slots")
        refs, weak, owners, helpers = Q["references"](Path(tmp), frames, body, measured, fixed)
        broad, compare_only, screened = Q["finite_helpers"](Path(tmp), frames, body, measured)
        paired = paired_sections(Path(tmp))
        arc = arc_slots(Path(tmp), resolver, frames, body, measured, fixed)
    require(measured.keys().isdisjoint(owners) and measured.keys().isdisjoint(helpers), "disjoint")
    metadata = dict(inputs=inputs, fixed_bindings=fixed, allocator_helpers=allocator, wrapper_sha256=digest(wrapper),
                    anchors=resolver.used, owner_witnesses=owners, helper_extents=helpers, excluded=OTHER,
                    screened=screened, pair_source_sha256=digest((HERE / "arc_pair.rs").read_bytes()))
    return compare(measured, read, fixed, refs, weak, arc, sorted(broad + compare_only), paired, metadata)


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
