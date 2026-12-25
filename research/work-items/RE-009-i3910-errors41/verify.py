"""Static node #115 proof. All prior dynamic classifications are preserved."""
from collections import Counter
from pathlib import Path
import argparse
import json

import comparison
import paths
from tables import Inspection, HERE, SHA, require, read, sha, detail


def slot_models(x):
    look = {"iterator": 0x3D56240, "error": 0x3D57B50, "vector": 0x3DA4C20,
            "row": 0x3D87230, "wrapper": 0x3D55E60}
    answers = {}
    for profile, models in read(HERE / "slots.json").items():
        results = {k: comparison.compare(x, look[k], model) for k, model in models.items()}
        for name, c in results.items():
            if profile.startswith("slot-vector-release-") and name == "vector":
                require(len(c["differences"]) == 40 and "lsda" in c["frame_differences"], "wrapper counterexample")
                continue
            if profile == "slot-vector-release-2" and name == "wrapper":
                require(len(c["differences"]) == 18, "O2 wrapper counterexample")
                continue
            comparison.verify_positive(c)
            # These are observed destinations, not blind placement or fresh byte credit.
            for f in models[name]["fields"]:
                off = f["offset"]
                symbol = f["symbol"]
                got = x.target(look[name], off)
                if symbol == "sdallocx":
                    require(got == 0x64DF4A0 and x.rel[got] == 0x635DE30, "deallocator")
                elif symbol == "_Unwind_Resume":
                    require(got == 0x63F0A50, "resume")
                elif "panic_in_cleanup" in symbol:
                    require(got == 0x64DF4C0 and x.rel[got] == 0x1680CAB, "cleanup panic")
                elif "release_error" in symbol:
                    require(got == look["error"], "iterator child")
                elif "vec..Vec" in symbol:
                    require(got == look["vector"], "vector child")
                else:
                    require("drop_in_place" in symbol and got == look["row"], "row child")
        answers[profile] = results
    return answers


def guards():
    # Model only the observed guard instructions. High words are intentionally
    # unconstrained for the 32-bit comparison so several counterexamples survive.
    def activates(family, outer, inner):
        enabled = (outer & 0xffffffff) == 2 if family == "point" else outer != 0
        return enabled and inner >= 2 and (inner & 0xffffffff) == 2

    tests = [("slot", 0, 2, False), ("slot", 1, 4, False), ("slot", 1, 3, False),
             ("slot", 1, 2, True), ("slot", 1, 2 + (1 << 32), True), ("point", 2, 0, False),
             ("point", 4, 2, False), ("point", 2, 2, True), ("point", 2, 2 + (1 << 32), True)]
    for family, outer, inner, target in tests:
        require(activates(family, outer, inner) == target, "tag control")
    # Follow only complete initialized argv items. Model the source NUL check
    # and successful parent validation, never the execution of a command.
    def would_quote_error(source, destination, allow=False):
        if b"\0" in source or b"\0" in destination.rpartition(b"/")[0]:
            return "path-check-before-quote"
        if not allow and b"\0" in destination:
            return "quote-error"
        return "no-quote-error"

    cases = []
    for n in (0, 1, 14, 15, 16, 382, 383, 384, 385):
        word = b"x" * n
        for src, dst, expected in [
            (word, b"/tmp/x ' $", "no-quote-error"),
            (word+b"\0", b"/tmp/x", "path-check-before-quote"),
            (b"/tmp/file", b"/tmp/x\0/"+word, "path-check-before-quote"),
            (b"/tmp/file", b"/tmp/"+word+b"x\0", "quote-error"),
        ]:
            require(would_quote_error(src, dst) == expected, "NUL control")
            cases.append([n, expected])
    require(would_quote_error(b"/tmp/file", b"/tmp/x\0", True) == "no-quote-error", "NUL policy")
    distinct = list(range(8))
    try:
        paths.combine_bytes(distinct[:1], distinct[1:5], distinct[3:7])
    except ValueError as e:
        require(str(e) == "overlapping byte", "pointer control")
    else:
        raise ValueError("pointer splice counterexample")
    return dict(guard_cases=tests, pathname_cases=cases, overlap_rejected=True, allow_nul_control=True)


def subjects(x, proof):
    prior = [r for r in x.previous["sites"] if r["mechanism"] == "error_drop"]
    expected = {0x2A978D0: 0x18E, 0x38F5E80: 6, 0x44E0800: 6, 0x4E507A0: 6,
                0x3D56240: 0x4F, 0x3D57B50: 0x2E, 0x3D87230: 0x36, 0x3DA4C20: 0x29}
    require({int(r["start"], 16) for r in prior} == set(expected) and len(prior) == 8, "sites")
    sites = []
    for r in prior:
        a = int(r["start"], 16)
        pc = a + expected[a]
        op = next(i for i in x.b.decode(a) if i.address == pc)
        require(detail(op) == r["instruction"] and r["pc"] == hex(pc) and
                op.op_str == "qword ptr [rax]" and r["classification"] == "excluded" and
                r["global_classification"] == "dynamic" and not r["targets"] and
                x.record(a)["body_sha256"] == x.previous["ranges"][hex(a)]["body_sha256"], "preserve exclusion")
        sites.append({k: r[k] for k in ("start", "pc", "instruction", "classification", "global_classification",
                                        "targets", "limits")})
    # Do not apply the following conditional reduction to the original eight slots.
    paths_by_owner = {"0x44681e0": "checked home or checkpoint basename",
                      "0x4e4a960": "two literals", "0x4e4ac70": "one literal",
                      "0x4e4af80": "height basename", "0x4e4b3f0": "height basename"}
    quote, string = proof["0x63fa258"]["drop"], proof["0x63fa198"]["drop"]
    require((quote, string) == ("0x14cb740", "0x14cb790"), "Storage receivers")
    graph = x.previous["debug"]["producers"]

    def walk(roots, excluded):
        work = list(roots)
        visited = set()
        leaves = set()
        while work:
            node = work.pop()
            if node in visited:
                continue
            visited.add(node)
            producer = graph[node]
            if "vtable" in producer:
                leaves.add(proof[producer["vtable"]]["drop"])
                continue
            for call in producer["calls"]:
                if call["pc"] in excluded:
                    require(call["target"] == "0x14cca10", "unexpected exclusion")
                    continue
                work.append(call["target"])
        return sorted(leaves)

    debug = []
    for use in x.previous["debug"]["uses"]:
        pc = int(use["drop_pc"], 16)
        owner = int(use["start"], 16)
        ins = next(i for i in x.b.decode(owner) if i.address == pc)
        x.record(owner)
        require(ins.op_str == "qword ptr [rax]" and ins.mnemonic == "call", "actual cleanup")
        broader = use["object_targets"]
        require(set(broader).issubset({v["drop"] for v in proof.values()}), "only verified producers")
        roots = use["object_origins"]["producers"]
        require(walk(roots, set()) == broader, "unpruned graph")
        excluded = []
        if use["start"] in paths_by_owner:
            excluded = ["0x1502ad5" if use["start"] == "0x44681e0" else "0x1502f5a"]
        narrower = walk(roots, excluded)
        if narrower != broader:
            require(set(broader) - set(narrower) == {quote} and string in narrower, "verified quote path")
            require(walk(roots, []) == broader, "retained alternate")
        debug.append(dict(start=use["start"], prior_storage=use["prior_storage"], site=hex(pc), excluded_calls=excluded if narrower != broader else [],
                          producers=use["object_origins"]["producers"], prior=broader, restricted=narrower,
                          justification=paths_by_owner.get(use["start"] if quote in broader else "")))
    require(len(debug) == 11 and sum(r["prior"] != r["restricted"] for r in debug) == 6 and
            sum(r["prior_storage"] and r["prior"] != r["restricted"] for r in debug) == 2, "use counts")
    return sites, debug


def main(write):
    x = Inspection()
    x.map_tables(paths.USERS)
    require(x.census["filters"]["six"] == [7112, 3443] and
            [x.census[k] for k in ("tables", "drops", "groups", "constructors")] == [46, 34, 20, 47],
            "shape census")
    trace = paths.Trace(x)
    trace.users()
    point = paths.point(trace)
    responses = paths.rpc_message(trace)
    paths.quote_gate(trace)
    destinations = paths.destinations(trace)
    proof = comparison.chains(x)
    residuals = comparison.residuals(x)
    controls = comparison.counterexamples(x, proof)
    models = slot_models(x)
    tests = guards()
    sites, debug = subjects(x, proof)
    summary = dict(tables=x.census["tables"], distinct_drops=x.census["drops"],
                   constructors=x.census["constructors"], shapes=x.census["groups"],
                   verified_chains=len(proof), unchanged_dynamic=len(sites),
                   selected_path_exclusions=len(sites), separate_cleanups=len(debug),
                   conditional_reductions=sum(d["prior"] != d["restricted"] for d in debug),
                   prior_edges=sum(len(row["prior"]) for row in debug),
                   conditional_edges=sum(len(row["restricted"]) for row in debug),
                   fdes=len(x.facts), rejections=len(controls["rejections"]))
    result = dict(target_sha256=SHA, summary=summary, subjects=sites, debug_cleanup=debug,
                  path_checks=trace.report(), report=point, prior_rpc_rendering=responses, destinations=destinations,
                  census=x.census, tables=x.tables, evidence=proof, controls=controls, guard_controls=tests,
                  slot_models=models, profile_comparison=residuals, functions={hex(k): v for k, v in x.facts.items()})
    raw = (json.dumps(result, sort_keys=True, indent=2)+"\n").encode()
    dest = HERE / "records.json"
    if write:
        dest.write_bytes(raw)
    require(raw == dest.read_bytes(), "observation replay")
    print("ELF", SHA)
    print(json.dumps(summary, sort_keys=True))
    print("plain table selectors", x.census["filters"])
    for name, rec in sorted(proof.items()):
        rows = rec["subjects"]
        print(name, rec["tag"], rec["profile"], rows["constructor"]["start"], rec["drop"],
              "constructor and six roles checked, outer and inner TypeId, allocation cleanup")
    for name, rec in models.items():
        print(name, {k: (r["actual"], len(r["differences"])) for k, r in rec.items()})
    print("point", point)
    print("prior RPC rendering", responses)
    for row in debug:
        print("observed cleanup", row["site"], row["prior"], row["restricted"])
    print("original sites remain dynamic", [r["pc"] for r in sites])
    print("PASS records.json", sha(raw))


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--write", action="store_true")
    main(p.parse_args().write)
