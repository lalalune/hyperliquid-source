"""Place the two archive windows offline with both subjects withheld."""
import argparse
import json
from pathlib import Path
import struct
from copy import deepcopy

import capture
import flow
from pair import A, B, N, Pair, ROLES, SHA, WI, compare, only, rels, require, sha
from resolve import link, plan
import unwind

HERE = Path(__file__).resolve().parent
PACKET = WI/"RE-009-i3910-wire38"


def serialize(x):
    return (json.dumps(x, indent=2, ensure_ascii=False)+"\n").encode()


def pins(name):
    return {path: digest for digest, path in
            (line.split("  ") for line in (HERE/name).read_text().splitlines())}


def predict(fill):
    model = json.loads((HERE/"compiler.json").read_bytes())
    t = Pair(fill)
    symbols, pools = plan(t, model)
    bodies = {a: link(a, model[role], symbols) for a, role in ROLES.items()}
    unwind.predict(t, model)
    trace = flow.verify(t, bodies)
    output = serialize(dict(target=SHA, compiler_sha256=sha((HERE/"compiler.json").read_bytes()),
                            concealed=t.spans, witnesses=t.proof, plans=t.plans, flow=trace,
                            body_sha256={hex(a): sha(b) for a, b in bodies.items()}))
    print("fill", hex(fill), len(t.spans), "hidden spans", len(t.index), "other frame records")
    for a, b in bodies.items():
        print("prediction", hex(a), sha(b))
    return t, model, symbols, pools, bodies, output


def controls(t, a, obj, target, syms, pools):
    if a == A:
        groups = {437: pools["initialize"], 488: pools["drop_body"], 552: pools["drop_headers"]}
    else:
        c = t.proof["constants"]
        groups = {456: pools["owned_hash"], 533: [s for s, _, col in c["encoding_locations"] if col == 9],
                  518: [s for s, _, col in c["header_locations"] if col == 9],
                  370: [t.proof["writer"]["table"], t.external(t.proof["conversion"]["header_hash"])[50][1]]}
    rival = []
    for off, values in groups.items():
        sym = only(s for k, s, _, _ in obj["fields"] if k == off)
        require(syms[sym] in values, "excluded selected competitor")
        for dest in values:
            if dest == syms[sym]:
                continue
            altered = link(a, obj, {**syms, sym: dest})
            diff = compare(altered, target, rels(obj))
            require(diff["relocation_qualified"] and not diff["raw_equal"], "rival mistaken for exact")
            rival.append(dict(field=off, alternative=dest, sha256=sha(altered),
                              differences=diff["raw_difference_offsets"]))
    invalid = []
    for offset, sym, _, add in obj["fields"]:
        wrong = link(a, obj, {**syms, sym: syms[sym]+1})
        require(wrong != target and compare(wrong, target, rels(obj))["relocation_qualified"],
                "displaced symbol")
        invalid.append(dict(field=offset, sha256=sha(wrong)))
    extra = {}
    if a == B:
        modified = deepcopy(obj)
        high = only(f for f in modified["fields"] if f[0] == 210)
        high[3] = -4
        bad = link(a, modified, syms)
        require(bad != target, "wrong upper half accepted")
        extra["same_half_twice"] = sha(bad)
    return dict(competing=rival, shifted=invalid, special=extra)


def compare_all(t, model, symbols, pools, bodies, predictions):
    t.unseal()
    for name in ("INPUTS.sha256", "sources.sha256"):
        for path, digest in pins(name).items():
            require(sha(Path(path).read_bytes()) == digest, "pin " + path)
    capture.check(model)
    prior = json.loads((HERE/"prior.json").read_bytes())["windows"]
    require([r["start"] for r in prior] == [A, B], "prior membership")
    blob = bytearray()
    replacements, records = [], []
    for old in prior:
        a = old["start"]
        n, obj = N[a], model[ROLES[a]]
        require(old["target"] == "node115" and old["end"] == a+n and
                (old["component"], old.get("dependency")) ==
                (("evm", None) if a == A else ("foundation", "vendored-crates")), "identity")
        s, reloc = old["source"], old["relocations"]
        src = Path(s["path"]).read_bytes()[s["offset"]:][:n]
        raw = bytes.fromhex(obj["body"])
        target = t.body(a)
        candidate = bodies[a]
        require(src == raw and sha(src) == s["body_sha256"] and
                sha(target) == old["target_body_sha256"], "source and target pins")
        fields = json.loads(Path(reloc["path"]).read_bytes())
        for key in reloc["pointer"]:
            fields = fields[key]
        require(capture.strip(fields) == obj["fields"], "old relocation fields")
        before = compare(src, target, fields)
        after = compare(candidate, target, [])
        require(before["relocation_qualified"] and after["raw_equal"], "compare")
        actual = t.external(a)
        require(set(actual) == {f[0] for f in obj["fields"]}, "decoded operand coverage")
        binding = []
        for off, name, kind, add in obj["fields"]:
            op, addr = actual[off]
            encoded = candidate[off:off+4]
            require(addr == symbols[name]+add+4 == a+off+4+struct.unpack("<i", encoded)[0],
                    "decoded destination")
            binding.append(dict(offset=off, symbol=name, kind=kind, addend=add,
                                pc=op.address, base=symbols[name], destination=addr, bytes=encoded.hex()))
        wrong = controls(t, a, obj, target, symbols, pools)
        wrong["rejected_flips"] = unwind.rejects(candidate, target)
        wrong["shifted_start"] = sha(t.read(a+1, n))
        require(candidate != t.read(a+1, n), "shifted start")
        frame = unwind.compare_frame(t, a)
        require(frame["first_equal"], "adjacency prediction failed")
        print(hex(a), "previous", before["raw_equal_bytes"], "of", n, "placed",
              after["raw_equal_bytes"], "fields", len(binding), "rivals", len(wrong["competing"]))
        print("search / FDE / LSDA", *(frame["rejected_flips"][k] for k in ("index", "fde", "lsda")),
              "nop delta", frame["nop_delta"], "sites", len(frame["sites"]),
              "LSDA alternatives", len(frame["candidates"]), "first matched", frame["first_equal"])
        records.append(dict(start=a, end=a+n, id=old["id"], source_offset=len(blob), symbol=obj["symbol"],
                            source_sha256=sha(candidate), target_sha256=sha(target), compiler_sha256=sha(src),
                            prior=before, final=after, fields=binding, frame=frame, controls=wrong))
        updated = deepcopy(old)
        updated.pop("relocations")
        basis = ("Reverse wire conversion and sibling ownership chain" if a == A else
                 "Transaction and receipt root writers, hash sibling order and liveness assumption")
        updated.update(prior_candidate=old, evidence=str(PACKET/"comparison.json"),
                       source=dict(path=str(PACKET/"placed.bin"), encoding="binary", offset=len(blob),
                                   length=n, body_sha256=sha(candidate)),
                       boundary_basis=f"Complete #115 FDE and {n}-byte Rust compiler object. "
                                      f"{basis} place {len(binding)} fields with both bodies, "
                                      "FDEs, search rows and LSDA intervals hidden. See packet for limits.")
        replacements.append(updated)
        blob.extend(candidate)
    totals = dict(bytes=len(blob), previous=sum(r["prior"]["raw_equal_bytes"] for r in records),
                  fields=sum(len(r["fields"]) for r in records),
                  rivals=sum(len(r["controls"]["competing"]) for r in records),
                  sites=sum(len(r["frame"]["sites"]) for r in records))
    require(totals["bytes"] == 1190 and totals["fields"] == 28 and totals["sites"] == 17, "scope")
    print("raw, no masks", totals)
    comparison = serialize(dict(target_sha256=SHA, predictions_sha256=sha(predictions),
                                placed_sha256=sha(blob), records=records, totals=totals))
    outputs = {"predictions.json": predictions, "placed.bin": bytes(blob), "comparison.json": comparison}
    proposals = serialize(dict(prior_shard_sha256=pins("shards.sha256"), windows=replacements,
                               data_windows=[], evidence_sha256={str(PACKET/k): sha(v) for k, v in outputs.items()}))
    return outputs, proposals


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--export", type=Path, help="output directory instead of frozen comparisons")
    parser.add_argument("--proposals", type=Path, help="private sidecar retaining both prior rows")
    args = parser.parse_args()
    print("static Linux x86-64 node #115", SHA)
    t, _, symbols, _, bodies, first = predict(0xcc)
    del t
    t, model, again, pools, repeated, second = predict(0x90)
    require((symbols, bodies, first) == (again, repeated, second), "changed with fill byte")
    outputs, proposals = compare_all(t, model, symbols, pools, bodies, first)
    for name, data in outputs.items():
        if args.export:
            args.export.mkdir(parents=True, exist_ok=True)
            (args.export/name).write_bytes(data)
        else:
            require((HERE/name).read_bytes() == data, "replay " + name)
        print(name, sha(data))
    if args.proposals:
        args.proposals.write_bytes(proposals)
    print("proposal", sha(proposals))


if __name__ == "__main__":
    main()
