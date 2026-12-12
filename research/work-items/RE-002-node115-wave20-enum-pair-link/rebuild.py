"""Place two Rust enum destructor calls using disjoint map and deque witnesses."""
import argparse
from collections import defaultdict
from itertools import product
import json
from pathlib import Path
import runpy
import struct
import tempfile

HERE = Path(__file__).resolve().parent
Q = runpy.run_path(str(HERE.parent / "RE-002-node115-wave20-vec-cleanup-link/rebuild.py"))
J = runpy.run_path(str(HERE.parent / "RE-002-node115-btree-drop-placement/rebuild.py"))
W, U, A, C, L, require, digest = [Q[n] for n in ("W", "U", "A", "C", "L", "require", "digest")]
FREE, UNWIND = Q["FREE"], Q["UNWIND"]
DEQUE = "_ZN94_$LT$alloc..collections..vec_deque..VecDeque$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h"
DIVIDE = 0x4800000


def definitions(root, deps):
    sources, rows = W["inputs"](root)
    selected = [(w, r, key, raw) for b, w, r, key, raw in rows if b == "b" and
                any(n in r["source_symbol"] for n in ("DequeOrMap", "MapOrDeque")) and len(key[1]) == 5]
    templates = W["compiler_templates"](deps, {key for _, _, key, _ in selected})
    measured = {}
    for w, r, key, raw in selected:
        name = r["source_symbol"]
        (fields, code), = [(fs, b) for n, fs, b in templates[key] if n == name]
        require(fields[0][3].startswith(J["MAP"]) and fields[1][3].startswith(DEQUE) and
                [f[3] for f in fields[2:]] == [FREE, FREE, UNWIND], "enum calls")
        require(w["dependency"] == "rust-core" and raw == code and w["start"] not in measured and
                [k for _, k, _, _ in fields] == [4, 4, 9, 9, 4] and
                all(a == -4 and code[p:p+4] == bytes(4) for p, _, a, _ in fields), "compiler section")
        measured[w["start"]] = w, name, fields, code
    require(len(measured) == 117, "dual drop cohort")
    return measured, sources


def calls(va, seq):
    direct = defaultdict(list)
    for p, b, op in seq:
        if op.startswith("call") and b[0] == 0xe8 and len(b) == 5:
            pc = va + p
            direct[pc + 5 + struct.unpack_from("<i", b, 1)[0]].append(pc)
    return direct


def map_candidates(tmp, frames, body, measured, iters):
    selected = []
    for va, end in sorted(frames.items()):
        if va in measured or not 144 <= end-va <= 2048:
            continue
        raw = body(va)
        i = raw.find(b"\xe8", 64, 128)
        while i >= 0:
            if va + i + 5 + struct.unpack_from("<i", raw, i + 1)[0] in iters:
                selected.append((va, raw))
                break
            i = raw.find(b"\xe8", i + 1, 128)
    result = {}
    for va, seq in L["decode"](tmp, selected):
        direct = calls(va, seq)
        targets = direct.keys() & iters.keys()
        if len(targets) != 1:
            continue
        it, = targets
        sites = direct[it]
        if len(sites) == 2 and 64 <= sites[0]-va < 128 and sites[0] == min(pc for ls in direct.values() for pc in ls):
            result[va] = dict(sha256=digest(body(va)), length=len(body(va)), iterator=it, calls=sites)
    return result


def owners(tmp, frames, body, measured, maps, deques):
    items = Q["callers"](frames, body, measured)
    verified, candidates = {}, defaultdict(list)
    for va, seq in L["decode"](tmp, items):
        dr = calls(va, seq)
        entries = dr.keys() & measured.keys()
        left, right = dr.keys() & maps.keys(), dr.keys() & deques
        if not entries or not left or not right:
            continue
        verified[va] = dict(sha256=digest(body(va)), length=len(body(va)),
                            calls={v: dr[v] for v in sorted(entries | left | right)},
                            maps=sorted(left), deques=sorted(right))
        for v in entries:
            candidates[v].append(va)
    choices = {}
    for v, sites in candidates.items():
        choices[v] = [sorted(set.intersection(*(set(verified[s][key]) for s in sites)))
                      for key in ("maps", "deques")]
    return verified, candidates, choices


def proposals(measured, maps, deques, choices):
    strong = {v: (first, second) for v, (first, second) in choices.items()
              if len(first) == len(second) == 1}
    require(len(strong) == 35, "singleton predictions")
    result = dict(strong)
    for va in sorted(measured.keys() - strong.keys()):
        anchors = [pair for w, pair in strong.items() if (w >= DIVIDE) == (va >= DIVIDE)]
        result[va] = [sorted(v for v in values if any(abs(v - pair[i][0]) < 16384 for pair in anchors))
                      for i, values in enumerate((maps, deques))]
    require(all(a and b for a, b in result.values()), "empty trial pool")
    return strong, result


def compare(measured, fixed, read, strong, options, witnesses, choices, metadata):
    outputs = {}
    for mode in ("linked", "finite"):
        archive, records, misses = bytearray(), [], []
        for va in sorted(measured):
            if (mode == "linked") != (va in strong):
                continue
            w, name, fields, code = measured[va]
            key_a, key_b = fields[0][3], fields[1][3]

            def link(a, b, slot=fixed[FREE]):
                return U["place"](code, fields, va, {**fixed, key_a: a, key_b: b, FREE: slot})

            a, b = options[va]
            trials = {link(x, y): (x, y) for x, y in product(a, b)}
            target = read(w)
            require(len(trials) == len(a) * len(b) and target in trials, "unmatched " + w["id"])
            left, right = trials[target]
            linked = link(left, right)
            if va in choices and any(v not in bucket for v, bucket in zip((left, right), choices[va])):
                misses.append(dict(id=w["id"], intersection=choices[va]))
            invalid, moved = link(right, left), link(left, right, fixed["memcmp"])
            require(left != right and linked == target and target not in (invalid, moved), "unmasked controls")
            records.append(dict(id=w["id"], source_symbol=name, source_sha256=digest(code),
                                dependency=w["dependency"], fields=fields, owners=sorted(witnesses.get(va, [])),
                                candidates=options[va], candidate_count=len(trials), bindings=[left, right],
                                before_raw_equal_bytes=sum(x == y for x, y in zip(code, target)),
                                wrong_binding=[right, left], wrong_binding_mismatches=sum(x != y for x, y in zip(invalid, target)),
                                wrong_free_mismatches=sum(x != y for x, y in zip(moved, target)),
                                offset=len(archive), length=len(linked), sha256=digest(linked)))
            archive.extend(linked)
        report = dict(target_sha256=A["TARGET"], mode=mode, records=records, bytes=len(archive),
                      linked_sha256=digest(archive), raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records),
                      partial_intersection_misses=misses)
        if mode == "linked":
            report.update(metadata)
        else:
            report["witness_report_sha256"] = digest(outputs["linked-comparison.json"])
        outputs[mode + "-code.bin"] = bytes(archive)
        outputs[mode + "-comparison.json"] = (json.dumps(report, indent=2) + "\n").encode()
    return outputs


def generate(root, deps, cc):
    node = (C["ROOT"] / C["TARGET"]).read_bytes()
    require(digest(node) == A["TARGET"], "node #115")
    measured, inputs = definitions(root, deps)
    wrapper = A["rallocx_wrapper"](deps, cc)
    read, fixed, allocator = A["index_node"](node, wrapper)
    text, = [s for s in C["sections"](node) if s["name"] == ".text"]
    shift = text["offset"] - text["address"]
    frames = {f["start"]: f["end"] for f in C["fde_extents"](node)[1] if f["section"] == ".text"}
    require(all(frames[v] == w["end"] for v, (w, *_) in measured.items()), "FDE extent")

    def body(va):
        return node[va + shift:frames[va] + shift]

    with tempfile.TemporaryDirectory() as tmp:
        iters, earlier = J["iterators"](root, read)
        maps = map_candidates(Path(tmp), frames, body, measured, iters)
        test, cmp, screened = Q["finite_helpers"](Path(tmp), frames, body, measured)
        deques = set(test + cmp)
        evidence, witnesses, raw = owners(Path(tmp), frames, body, measured, maps, deques)
        strong, options = proposals(measured, maps, deques, raw)
    require(all(measured.keys().isdisjoint(pool) for pool in (iters, maps, deques, evidence)), "overlap")
    metadata = dict(inputs=inputs, fixed_bindings=fixed, allocator_helpers=allocator, wrapper_sha256=digest(wrapper),
                    iterator_inputs=earlier, iterators=iters, maps=maps, deques=sorted(deques),
                    deque_screened=screened, owner_witnesses=evidence)
    return compare(measured, fixed, read, strong, options, witnesses, raw, metadata)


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
