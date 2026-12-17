"""Test Wave 20 iterator bindings from independent callers and compiler deallocation strides."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import re
import runpy
import struct
import tempfile

HERE = Path(__file__).resolve().parent
Q = runpy.run_path(str(HERE.parent / "RE-002-node115-wave20-vec-cleanup-link/rebuild.py"))
J = runpy.run_path(str(HERE.parent / "RE-002-node115-btree-drop-placement/rebuild.py"))
W, U, A, C, L, require, digest = [Q[n] for n in ("W", "U", "A", "C", "L", "require", "digest")]
E, FREE = J["E"], Q["FREE"]


def inputs(root, deps, fixed):
    groups, sources, outside = E["callers"](root, deps, fixed)
    listing = {}
    reports = {}
    for mode in ("linked", "finite"):
        blob = (E["HERE"] / (mode + "-comparison.json")).read_bytes()
        prior = json.loads(blob)
        require(prior["target_sha256"] == A["TARGET"], "old packet digest")
        reports[mode] = digest(blob)
        listing[mode] = {r["id"] for r in prior["records"]}
    every, measured, held = set(), {}, set()
    for rows in groups.values():
        rows = sorted(rows, key=lambda t: t[0]["start"])
        if len(rows) >= 16:
            held.update(rows[i][0]["id"] for i in (0, len(rows)//2, -1))
        for w, r, raw, fields, helper in rows:
            va = w["start"]
            every.add(va)
            if w["id"] not in listing["linked"]:
                measured[va] = w, r, raw, fields, helper
    require(len(every) == 519 and len(held) == 45 and len(outside) == 117 and
            {w["id"] for w, *_ in measured.values()} == listing["finite"] | held and
            len(measured) == 439 and not held & listing["finite"], "prior partitions")
    return measured, every, held, sources, reports


def multiplier(ins, index):
    # Recognize only the simple register scaling patterns at the release site.
    values = {}
    for _, _, op in ins[max(0, index-14):index]:
        if op.startswith(("call", "jmp", "ret")):
            values.clear()
        elif m := re.fullmatch(r"shl +[$]0x([0-9a-f]+),(%r\w+)", op):
            values[m[2]] = 1 << int(m[1], 16)
        elif m := re.fullmatch(r"imul +[$]0x([0-9a-f]+),(%r\w+),(%r\w+)", op):
            values[m[3]] = int(m[1], 16)
        elif m := re.fullmatch(r"lea +\((%r\w+),(%r\w+),([1248])\),(%r\w+)", op):
            if m[1] == m[2]:
                values[m[4]] = values.get(m[1], 1) * (1 + int(m[3]))
        elif m := re.fullmatch(r"mov +(%r\w+),(%r\w+)", op):
            if m[1] in values:
                values[m[2]] = values[m[1]]
            else:
                values.pop(m[2], None)
    return values.get("%rsi")


def strides(tmp, measured):
    out = {}
    for va, seq in L["decode"](tmp, [(v, raw) for v, (_, _, raw, _, _) in sorted(measured.items())]):
        fields = measured[va][3]
        offsets = {pos for pos, _, _, name in fields if name == FREE}
        i = next(i for i, (p, b, _) in enumerate(seq)
                 if p + 2 in offsets and b[:2] in (b"\xff\x15", b"\xff\x25"))
        first = seq[i][0] + 2
        scale = multiplier(seq, i)
        require(scale and scale % 8 == 0, "unsupported allocator scale")
        out[va] = dict(field=first, multiplier=scale)
    return out


def edges(tmp, frames, body, every, measured, scales, iters, free):
    items = Q["callers"](frames, body, measured)
    owners, observations, simple = {}, defaultdict(list), defaultdict(set)
    for va, seq in L["decode"](tmp, [(v, b) for v, b in items if v not in every]):
        direct, sites = defaultdict(list), []
        for i, (p, b, op) in enumerate(seq):
            pc = va + p
            if op.startswith("call") and b[0] == 0xe8 and len(b) == 5:
                direct[pc + 5 + struct.unpack_from("<i", b, 1)[0]].append(pc)
            if b[:2] not in (b"\xff\x15", b"\xff\x25") or len(b) != 6:
                continue
            if pc + 6 + struct.unpack_from("<i", b, 2)[0] != free:
                continue
            value = multiplier(seq, i)
            if value:
                cleared = any(s == "xor    %edx,%edx" for _, _, s in seq[max(0, i-12):i])
                stores = [va+off for off, _, s in seq[:i] if p-off <= 160 and
                          s.startswith("movq   $0x0,") and "%rsp" in s]
                sites.append((pc, value, cleared, stores))
        drops, helpers = direct.keys() & measured.keys(), direct.keys() & iters.keys()
        if not drops or not helpers:
            continue
        owners[va] = dict(sha256=digest(body(va)), length=len(body(va)),
                          direct={v: direct[v] for v in sorted(drops | helpers)})
        for v in sorted(drops):
            for p, value, cleared, stores in sites:
                if scales[v]["multiplier"] != value:
                    continue
                for q in sorted(helpers):
                    for pc in direct[q]:
                        if not 0 < pc-p <= 96:
                            continue
                        simple[v].add(q)
                        if cleared and len(stores) >= 2:
                            observations[v].append(dict(owner=va, release=p, scale=value, helper=q,
                                                        iterator_call=pc, zero_stores=stores))
    require(every.isdisjoint(owners) and every.isdisjoint(iters), "owner overlap")
    return owners, observations, simple


def compare(measured, read, fixed, iters, held, scales, observations, simple, metadata):
    answers = {}
    candidates = {v: sorted({edge["helper"] for edge in observations.get(v, [])}) for v in measured}
    controls, deferred = [], []
    for mode in ("linked", "finite"):
        archive, records = bytearray(), []
        for va, (w, r, raw, fields, helper) in sorted(measured.items()):
            old = w["id"] not in held
            both = len(candidates[va]) == 1
            if both != (mode == "linked"):
                continue

            def link(value, free=fixed[FREE]):
                return U["place"](raw, fields, va, {helper: value, FREE: free})

            trials = {link(q): q for q in candidates[va] if both}
            weak = sorted(simple.get(va, []))
            relaxed = link(weak[0]) if len(weak) == 1 else None
            target = read(w)
            if relaxed is not None and relaxed != target:
                controls.append(dict(id=w["id"], binding=weak[0], sha256=digest(relaxed),
                                     mismatches=[i for i, (a, b) in enumerate(zip(relaxed, target)) if a != b]))
            if not both and old:
                deferred.append(dict(id=w["id"], choices=candidates[va]))
                continue
            if not both:
                trials = {link(v): v for v in iters}
            require(target in trials, "no match " + w["id"])
            value = trials[target]
            linked = link(value)
            other = next(q for q in sorted(iters) if q != value)
            wrong, moved = link(other), link(value, fixed["memcmp"])
            require(linked == target and target not in (wrong, moved), "raw comparison or control")
            records.append(dict(id=w["id"], dependency=w["dependency"], source_symbol=r["source_symbol"],
                                fields=fields, source_sha256=digest(raw), binding=value, candidate_count=len(trials),
                                previously_finite=old, scale=scales[va], observations=observations.get(va, []),
                                before_raw_equal_bytes=sum(a == b for a, b in zip(raw, target)),
                                wrong_binding=other, wrong_binding_mismatches=sum(a != b for a, b in zip(wrong, target)),
                                wrong_free_mismatches=sum(a != b for a, b in zip(moved, target)),
                                offset=len(archive), length=len(linked), sha256=digest(linked)))
            archive.extend(linked)
        report = dict(target_sha256=A["TARGET"], mode=mode, records=records, bytes=len(archive),
                      linked_sha256=digest(archive), raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records))
        if mode == "linked":
            report.update(metadata)
        else:
            report.update(witness_report_sha256=digest(answers["linked-comparison.json"]),
                          relaxed_failures=controls, deferred_prior_finite=deferred)
        answers[mode + "-code.bin"] = bytes(archive)
        answers[mode + "-comparison.json"] = (json.dumps(report, indent=2) + "\n").encode()
    return answers


def generate(root, deps, cc):
    node = (C["ROOT"] / C["TARGET"]).read_bytes()
    require(digest(node) == A["TARGET"], "node #115")
    wrapper = A["rallocx_wrapper"](deps, cc)
    read, fixed, allocator = A["index_node"](node, wrapper)
    measured, every, held, sources, reports = inputs(root, deps, fixed)
    text, = [s for s in C["sections"](node) if s["name"] == ".text"]
    shift = text["offset"] - text["address"]
    frames = {f["start"]: f["end"] for f in C["fde_extents"](node)[1] if f["section"] == ".text"}
    require(all(frames[v] == w["end"] for v, (w, *_) in measured.items()), "FDE extent")

    def body(va):
        return node[va + shift:frames[va] + shift]

    with tempfile.TemporaryDirectory() as tmp:
        iters, earlier = J["iterators"](root, read)
        scales = strides(Path(tmp), measured)
        witnesses, observations, simple = edges(Path(tmp), frames, body, every, measured, scales, iters, fixed[FREE])
    metadata = dict(inputs=sources, previous=reports, fixed_bindings=fixed, allocator_helpers=allocator,
                    wrapper_sha256=digest(wrapper), iterator_inputs=earlier, iterators=iters, owners=witnesses)
    return compare(measured, read, fixed, iters, held, scales, observations, simple, metadata)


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
