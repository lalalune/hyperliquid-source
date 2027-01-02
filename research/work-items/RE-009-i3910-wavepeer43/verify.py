"""RE-009 #3910. Compare sealed plans, keep disjoint proposals and all dissent."""
import argparse
from collections import Counter
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from predict import DEST, DIGEST, HOME, canonical, check, hidden, load, one, scoped, sha
from review import FIRST

FINAL = Path("research/work-items/RE-009-i3910-wavepeer43")
SEALS = {
    "forecast.json": FIRST,
    "review.json": "6eb290fd3e8560484d3d38e56f68aa63a843db1de6e6f50fd374eb33efe6652a",
    "previous.json": "84fd6cda5f0e996684996c50a6e99c2510ad1a20ef24390cf26f89c195f50b6f",
    "boat.log": "dc57a645ffe54c615a8b40841fc0a3304197fe51bc8b60fa7a8eee6063a39ea4",
}


def run_forecasts():
    for key, digest in SEALS.items():
        check(sha((DEST/key).read_bytes()) == digest, "seal " + key)
    with tempfile.TemporaryDirectory() as d:
        f = Path(d)/"models.json"
        for source in (HOME/"project.py", DEST/"predict.py", DEST/"review.py"):
            subprocess.run([sys.executable, "-B", str(source), str(f)], check=True)
    print("sealed before native comparison", flush=True)


def history():
    spec = importlib.util.spec_from_file_location("ancestor", HOME/"verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    report, data, priors = mod.verify()
    check(canonical(report) == (HOME/"comparison.json").read_bytes(), "ancestry report")
    check(data == (HOME/"placed.bin").read_bytes(), "ancestry binary")
    rows = json.loads((DEST/"previous.json").read_bytes())
    by_pc = {w["start"]: w for w in mod.propose(report, priors)["windows"]}
    check(len(rows) == 14 and all(by_pc[w["start"]] == w for w in rows), "previous rows")
    print("ancestry", report["summary"]["windows"], report["summary"]["bytes"],
          report["summary"]["predicted"], "earlier predictions replayed")
    return mod, report, rows


def emit(name, data, write):
    raw = data if isinstance(data, bytes) else canonical(data)
    if write:
        (DEST/name).write_bytes(raw)
    check(raw == (DEST/name).read_bytes(), "drift " + name)
    print(sha(raw), name)


def prepare(rows, plan, prior, mod):
    selected = set()
    prepared = []
    for w in rows:
        a = w["start"]
        predictions = [p for p in plan if p["start"] == a]
        if not predictions:
            continue
        check(w["component"] == "abci" and w["target"] == "node115", "ownership")
        i = w["relocations"]["pointer"][1]
        entry = prior["records"][i]
        check(a == entry["start"] and entry["id"] == w["id"], "previous comparison")
        old = mod.read_source(w["source"])
        buf = bytearray(old)
        positions = {f["offset"]: f for f in entry["relocations"]}
        for q in predictions:
            o = q["offset"]
            check((a, o) not in selected and positions.pop(o) == mod.checked_fields([q])[0],
                  "duplicate or modified operand")
            check(old[o:o+4] == bytes(4) and q["proof"], "open input")
            struct.pack_into("<i", buf, o, q["target"]+q["addend"]-a-o)
            check(buf[o:o+4].hex() == q["predicted"], "displacement")
            selected.add((a, o))
        prepared.append((w, entry, old, bytes(buf), predictions, list(positions.values())))
    check(len(selected) == len(plan), "unused prediction")
    return prepared


def compare(stage, mod, prepared, view, write):
    prefix = "" if stage == "first" else stage+"-"
    evidence = prefix + "comparison.json"
    linked = prefix + "placed.bin"
    chosen, records, data = [], [], bytearray()
    controls, totals, errors = Counter(), Counter(), []
    scope, reserved = scoped()
    for w, previous, old, buf, plan, rest in prepared:
        a, n = w["start"], len(buf)
        native = view.body(a, n)
        check(sha(native) == w["target_body_sha256"], "changed subject")
        attempt = mod.bp.compare(buf, native, rest)
        facts, dissent = [], []
        for q in plan:
            o = q["offset"]
            actual = a+o+hidden.word(native, o)-q["addend"]
            match = q["target"] == actual
            if not match:
                dissent.append((a, o))
            alternatives = scope[a, o]["candidates"]
            check(actual in alternatives and q["target"] in alternatives, "outside scope")
            if match:
                for x in alternatives:
                    if x != q["target"]:
                        trial = bytearray(buf)
                        struct.pack_into("<i", trial, o, x+q["addend"]-a-o)
                        check(not mod.bp.compare(trial, native, rest)["relocation_qualified"],
                              "alternate destination accepted")
                        controls["other_destination"] += 1
            facts.append(dict(offset=o, role=q["role"], kind=q["kind"], addend=q["addend"],
                              proof=q["proof"], predicted=q["target"], observed=actual,
                              predicted_bytes=buf[o:o+4].hex(), observed_bytes=native[o:o+4].hex(),
                              match=match))
        check(bool(attempt["relocation_qualified"]) == (not dissent), "raw/masked inconsistency")
        accepted = not dissent
        final = buf if accepted else old
        masks = rest if accepted else previous["relocations"]
        after = mod.bp.compare(final, native, masks)
        check(after["relocation_qualified"], "comparison failure")
        check(all((a, f["offset"]) in reserved for f in rest), "scope leak")
        controls.update(mod.negative(final, native, masks, plan if accepted else []))
        frame = view.frame(a)
        check(previous["frame"]["native"] == mod.show(frame) and frame["range"] == n,
              "changed unwind")
        for name in ("cfa", "cie", "lsda"):
            if frame[name]:
                altered = dict(frame)
                altered[name] = bytes([frame[name][0] ^ 1]) + frame[name][1:]
                check(mod.unwind.differences(frame, altered) == [name], "frame negative")
                controls["changed_"+name] += 1
        size = int(accepted)
        row = dict(start=a, end=a+n, size=n, id=w["id"], family=previous["family"],
                   accepted=accepted, source_offset=len(data), source_length=n, prior_sha256=sha(old),
                   source_body_sha256=sha(final), target_body_sha256=sha(native), frame=previous["frame"],
                   fields=facts, relocations=masks, predecessor=previous["comparison"],
                   raw_equal_bytes=after["raw_equal_bytes"], comparison=after,
                   trial=dict(sha256=sha(buf), comparison=attempt, masks=rest,
                              differences=[[j, b, c] for j, (b, c) in enumerate(zip(buf, native))
                                           if b != c]))
        if accepted:
            check(after["raw_equal_bytes"] > previous["raw_equal_bytes"], "zero improvement")
            source = dict(path=str(FINAL/linked), encoding="binary", offset=len(data), length=n,
                          body_sha256=sha(final))
            new = dict(w, source=source, prior_candidate=w, evidence=str(FINAL/evidence))
            if rest:
                new["relocations"] = dict(path=new["evidence"],
                                           pointer=["records", len(records), "relocations"])
            else:
                del new["relocations"]
            chosen.append(new)
        records.append(row)
        data.extend(final)
        errors.extend(dissent)
        totals.update(dict(subjects=1, bytes=n, attempts=len(plan), successes=len(plan)-len(dissent),
                           proposed=size, proposed_bytes=n*size, proposed_raw=after["raw_equal_bytes"]*size,
                           proposed_prior=previous["raw_equal_bytes"]*size,
                           unmasked=len(plan)*size, open=len(masks), prior=previous["raw_equal_bytes"],
                           raw=after["raw_equal_bytes"], complete=int(after["raw_equal"]),
                           frame_equal=int(previous["frame"]["comparison"] == "equal"),
                           frame_padding=int(previous["frame"]["comparison"] == "padding"),
                           sites=len(frame["sites"] or [])))
    check(errors == ([(0x3b84a10, 60), (0x44e84b0, 43)] if stage == "first" else []),
          "unexpected losses")
    report = dict(target_sha256=DIGEST, stage=stage, post_reveal=stage != "first",
                  forecast_sha256=SEALS["forecast.json" if stage == "first" else "review.json"],
                  placed_sha256=sha(data), summary=totals, controls=controls, records=records)
    emit(evidence, report, write)
    emit(linked, bytes(data), write)
    files = [evidence, linked, "previous.json", "forecast.json", "predict.py", "verify.py"]
    if stage != "first":
        files.extend(["review.json", "review.py", "boat.log", "probe.py", "probe.rs", "probe.sh"])
    proposal = dict(windows=chosen, data_windows=[],
                    evidence_sha256={str(FINAL/f): sha((DEST/f).read_bytes()) for f in files})
    print(stage, dict(totals))
    print(stage, "controls", dict(controls))
    return canonical(proposal)


def main():
    p = argparse.ArgumentParser(allow_abbrev=False)
    p.add_argument("--write", action="store_true")
    p.add_argument("--proposals", type=Path, help="existing directory for three disjoint proposals")
    args = p.parse_args()
    run_forecasts()
    model, old, priors = history()
    first = json.loads((DEST/"forecast.json").read_bytes())
    second = json.loads((DEST/"review.json").read_bytes())
    plans = {"first": first["records"], "reserve": [second["reserve"]["replacement"]],
             "stream": [second["stream"]["replacement"]]}
    prepared = {k: prepare(priors, b, old, model) for k, b in plans.items()}
    view = model.unwind.load_target()
    observed = set()
    for stage, inputs in prepared.items():
        proposal = compare(stage, model, inputs, view, args.write)
        for w in json.loads(proposal)["windows"]:
            check(w["start"] not in observed, "overlapping proposals")
            observed.add(w["start"])
        name = ("" if stage == "first" else stage+"-") + "replacements.json"
        if args.proposals:
            (args.proposals/name).write_bytes(proposal)
        print(sha(proposal), name)
    check(observed == {r["start"] for r in priors}, "missing historical row")


if __name__ == "__main__":
    main()
