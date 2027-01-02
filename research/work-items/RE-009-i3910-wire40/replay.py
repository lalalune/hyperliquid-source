"""Reconstruct the block drop and two diagnostics. Bound the archive hash cache."""
import argparse
from copy import deepcopy
import json
from pathlib import Path
import struct

import alias
import bindings
import extract
from hold import A, B, C, D, N, FourHeld, ROLES, SHA, WI, compare, only, rels, require, sha

HERE = Path(__file__).resolve().parent
PACKET = WI/"RE-009-i3910-wire40"


def serialize(x):
    return (json.dumps(x, indent=2, ensure_ascii=False)+"\n").encode()


def pins(name):
    return {path: digest for digest, path in
            (line.split("  ") for line in (HERE/name).read_text().splitlines())}


def predict(fill):
    model = json.loads((HERE/"compiler.json").read_bytes())
    t = FourHeld(fill)
    symbols, pools = bindings.plan(t, model)
    bodies = {a: bindings.link(a, model[role], symbols) for a, role in ROLES.items()}
    bindings.frames(t, model)
    flow = alias.predict(t)
    output = serialize(dict(target=SHA, compiler_sha256=sha((HERE/"compiler.json").read_bytes()),
                            concealed=t.spans, witnesses=t.proof, plans=t.plans, symbols=symbols,
                            signed=flow[0], body_sha256={hex(a): sha(b) for a, b in bodies.items()}))
    print("fill", hex(fill), len(t.spans), "hidden spans", len(t.index), "other frame records")
    for a, b in bodies.items():
        print("prediction", hex(a), sha(b))
    return t, model, symbols, pools, bodies, output, flow


def controls(t, a, obj, target, syms, pools):
    if a == B:
        groups = {49: pools["tx"], 377: pools["header"]}
    else:
        groups = {16: [syms[obj["fields"][0][1]], syms["_rjem_sdallocx"]]}
    rival = []
    for off, values in groups.items():
        sym = only(s for k, s, _, _ in obj["fields"] if k == off)
        require(syms[sym] in values, "excluded selected competitor")
        for dest in values:
            if dest == syms[sym]:
                continue
            altered = bindings.link(a, obj, {**syms, sym: dest})
            diff = compare(altered, target, rels(obj))
            require(diff["relocation_qualified"] and not diff["raw_equal"], "rival mistaken for exact")
            rival.append(dict(field=off, alternative=dest, sha256=sha(altered),
                              differences=diff["raw_difference_offsets"]))
    invalid = []
    for offset, sym, _, add in obj["fields"]:
        wrong = bytearray(bindings.link(a, obj, syms))
        struct.pack_into("<i", wrong, offset, syms[sym]+1+add-a-offset)
        require(wrong != target and compare(wrong, target, rels(obj))["relocation_qualified"],
                "displaced operand")
        invalid.append(dict(field=offset, sha256=sha(wrong)))
    return dict(competing=rival, shifted=invalid)


def compare_all(t, model, symbols, pools, bodies, predictions, flow):
    t.unseal()
    for path, digest in pins("INPUTS.sha256").items():
        require(sha(Path(path).read_bytes()) == digest, "pin " + path)
    extract.check(model)
    history = json.loads((HERE/"prior.json").read_bytes())
    prior = history["windows"]
    require([r["start"] for r in prior] == [B, C, D], "prior membership")
    observed = alias.verify(t, flow)
    require(history["open"]["start"] == A and history["open"]["source"]["body_sha256"] == sha(flow[1])
            and history["open"]["target_body_sha256"] == observed["sha256"], "open row pins")
    print(hex(A), "still open", len(flow[0]["unresolved"]), "of 72", observed["variants"],
          "permutations", len(flow[0]["rejected_states"]), "state controls")
    for name, d in observed["rejected"].items():
        print(name, d["correct_fields"], "of 5 correct, different bytes", d["diff"])
    blob = bytearray()
    replacements, records = [], []
    for old in prior:
        a = old["start"]
        n, obj = N[a], model[ROLES[a]]
        require(old["target"] == "node115" and old["end"] == a+n and
                (old["component"], old.get("dependency")) ==
                (("foundation", "rust-core") if a == B else ("abci", "rust-alloc")), "identity")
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
        require([[f["offset"], f["kind"], f["addend"]] for f in fields]
                == [[o, k, d] for o, _, k, d in obj["fields"]], "old relocation fields")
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
        wrong["rejected_flips"] = bindings.reject_mutations(candidate, target)
        wrong["shifted_start"] = sha(t.read(a+1, n))
        require(candidate != t.read(a+1, n), "shifted start")
        frame = bindings.compare_frame(t, a)
        print(hex(a), "previous", before["raw_equal_bytes"], "of", n, "placed",
              after["raw_equal_bytes"], "fields", len(binding), "rivals", len(wrong["competing"]))
        print("search / FDE / LSDA", *(frame["rejected_flips"].get(k, 0) for k in ("index", "fde", "lsda")),
              "sites", len(t.plans[a].get("sites", [])))
        records.append(dict(start=a, end=a+n, id=old["id"], source_offset=len(blob), symbol=obj["symbol"],
                            source_sha256=sha(candidate), target_sha256=sha(target), compiler_sha256=sha(src),
                            prior=before, final=after, fields=binding, frame=frame, controls=wrong))
        updated = deepcopy(old)
        updated.pop("relocations")
        basis = ("Context and ring drops plus header liveness" if a == B else
                 "Diagnostic references and unique Formatter::pad GOT slot")
        updated.update(prior_candidate=old, evidence=str(PACKET/"comparison.json"),
                       source=dict(path=str(PACKET/"placed.bin"), encoding="binary", offset=len(blob),
                                   length=n, body_sha256=sha(candidate)),
                       boundary_basis=f"Complete #115 FDE and {n}-byte Rust compiler object. "
                                      f"{basis} place {len(binding)} fields with four bodies, "
                                      "FDEs, search rows and LSDA intervals hidden. See packet for limits.")
        replacements.append(updated)
        blob.extend(candidate)
    totals = dict(bytes=len(blob), previous=sum(r["prior"]["raw_equal_bytes"] for r in records),
                  fields=sum(len(r["fields"]) for r in records),
                  rivals=sum(len(r["controls"]["competing"]) for r in records),
                  sites=len(t.plans[B]["sites"]))
    require(totals["bytes"] == 470 and totals["fields"] == 15 and totals["rivals"] == 31, "scope")
    print("raw, no masks", totals)
    comparison = serialize(dict(target_sha256=SHA, predictions_sha256=sha(predictions),
                                placed_sha256=sha(blob), records=records, totals=totals, open=observed))
    outputs = {"predictions.json": predictions, "placed.bin": bytes(blob), "comparison.json": comparison}
    proposals = serialize(dict(prior_shard_sha256=pins("shards.sha256"), windows=replacements,
                               data_windows=[], evidence_sha256={str(PACKET/k): sha(v) for k, v in outputs.items()}))
    return outputs, proposals


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--export", type=Path, help="output directory instead of frozen comparisons")
    parser.add_argument("--proposals", type=Path, help="private sidecar retaining the exact prior rows")
    args = parser.parse_args()
    print("static Linux x86-64 node #115", SHA)
    t, _, symbols, _, bodies, first, trial = predict(0xcc)
    del t
    t, model, again, pools, repeated, second, flow = predict(0x90)
    require((symbols, bodies, first, trial) == (again, repeated, second, flow), "changed with fill byte")
    outputs, proposals = compare_all(t, model, symbols, pools, bodies, first, flow)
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
