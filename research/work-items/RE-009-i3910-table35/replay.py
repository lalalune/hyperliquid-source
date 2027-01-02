#!/usr/bin/env python3
"""RE-009 #3910. Predict the six EVM table helpers with every subject and FDE withheld."""
import argparse
from copy import deepcopy
from sealed import HERE, LOW, HIGH, STARTS, Six, compiler, Path, SHA, compare, json, require, sha, struct, witness
from objects import Unit
from infer import CONTRACT, CODE_OFFSETS, infer, item

PACKET = Path("research/work-items/RE-009-i3910-table35")


def encoded(data):
    return (json.dumps(data, indent=2) + "\n").encode()


def place(a, body, fields, values):
    out = bytearray(body)
    for row in fields:
        off = row["offset"]
        dest = values[row["role"]]
        struct.pack_into("<i", out, off, dest + row["addend"] - a - off)
    return bytes(out)


def predict(fill):
    t = Six(fill)
    unit = Unit((HERE / "unit.bin").read_bytes())
    require(unit.sha == item(HERE, "builds.json")["base"]["unit_sha256"], "compiler artifact")
    plan = infer(t, unit)
    bodies = {a: place(a, code, rows, plan[a]) for a, (_, code, rows) in unit.rows.items()}
    require(t.sealed and not set(STARTS).intersection(t.fdes), "holdout")
    print("covered", hex(fill), hex(LOW), hex(HIGH), "six FDEs",
          "placements", sha(encoded(plan)), "bodies", sha(b"".join(bodies.values())))
    return t, unit, plan, bodies


def controls(t, a, unit, plan, target):
    sec, raw, fields = unit.rows[a]
    values = plan[a]
    for j in range(len(target)):
        changed = bytearray(target)
        changed[j] ^= 1
        require(not compare(changed, target, [])["raw_equal"], "undetected byte mutation")
    require(t.read(a+1, len(target)) != target and target[:-1] != target, "shift or truncation")
    for row in fields:
        changed = bytearray(target)
        changed[row["offset"]] ^= 1
        require(compare(raw, changed, fields)["relocation_qualified"] and changed != target,
                "failed relocation control")

    def reject(updates):
        alternate = place(a, raw, fields, values | updates)
        require(alternate != target and compare(raw, alternate, fields)["relocation_qualified"],
                "unrejected alternative")

    swaps = []
    for x, y in (("malloc", "free"), ("concat", "pair"), ("io", "error"), ("string_fmt", "error_fmt")):
        if x in values:
            reject({x: values[y], y: values[x]})
            swaps.append([x, y])
    rivals = {}
    for role, pool in t.proof["pools"].items():
        if role not in values or role in ("panic", "handle", "base64", "format_inner", "error_fmt"):
            continue
        choices = set(pool)
        if role == "read":
            choices.update(plan[v]["read"] for v in STARTS[3:])
        choices.discard(values[role])
        for dest in choices:
            reject({role: dest})
        rivals[role] = sorted(choices)
    return dict(single_bit_bytes=len(raw), shifted=1, truncated=1, field_flips=len(fields),
                swap_roles=swaps, competitors=rivals, competing_count=sum(map(len, rivals.values())))


def verify(t, unit, plan, bodies):
    # The previous masked records and the subject's actual code first enter here.
    t.unseal()
    for line in (HERE / "INPUTS.sha256").read_text().splitlines():
        digest, path = line.split("  ")
        require(sha(Path(path).read_bytes()) == digest, "input " + path)
    code = item(CONTRACT, "census.json")["records"][0]
    require(code["source_offset"] == 0 and code["source_body_sha256"] == t.proof["contract"]["source_sha256"]
            and [(r["offset"], r["type"], r["addend"]) for r in code["relocations"]] ==
            [(o, 4 if o in (25, 708, 722, 797, 816, 824) else 9, -4) for o in CODE_OFFSETS],
            "contract compiler geometry")
    before = item(HERE, "prior.json")["windows"]
    require(tuple(r["start"] for r in before) == STARTS, "unchanged prior membership")
    image = witness.unwind.Image(t.data, witness.unwind.TARGET_NAMES)
    rows, proposals, placed = [], [], bytearray()
    for old in before:
        a = old["start"]
        source, ref = old["source"], old["relocations"]
        require(old["component"] == "evm" and old["target"] == "node115", "existing ownership")
        surviving = json.loads(Path(ref["path"]).read_bytes())
        for key in ref["pointer"]:
            surviving = surviving[key]
        sec, raw, fields = unit.rows[a]
        n = len(raw)
        prior = Path(source["path"]).read_bytes()[source["offset"]:][:n]
        require(sha(prior) == source["body_sha256"] and old["end"] == a+n, "old source")
        target = t.body(a)
        require(target == bodies[a] and sha(target) == old["target_body_sha256"], "unmasked comparison")
        require(compare(raw, target, fields)["relocation_qualified"] and
                compare(prior, target, surviving)["relocation_qualified"], "compiler and prior masks")
        actual = t.external(a)
        previous = {r["offset"] for r in surviving}
        require(previous <= set(actual) == {r["offset"] for r in fields}, "instruction operands")
        resolutions = []
        for r in fields:
            off = r["offset"]
            op, value = actual[off]
            require(plan[a][r["role"]] == value, "decoded reference")
            resolutions.append(dict(**r, pc=hex(op.address), address=hex(value), prior_open=off in previous,
                                    predicted=bodies[a][off:off+4].hex()))
        frame = unit.obj.frame(sec, 0)
        diff = witness.unwind.differences(frame, image.frame(a))
        require(not diff, "unwind comparison")
        tests = controls(t, a, unit, plan, target)
        w = deepcopy(old)
        w.pop("relocations")
        w.update(source=dict(path=str(PACKET / "placed.bin"), encoding="binary", offset=len(placed),
                             length=n, body_sha256=sha(bodies[a])),
                 evidence=str(PACKET / "records.json"), prior_candidate=old,
                 boundary_basis=f"Entire #115 FDE and rustc 1.95.0 post-ThinLTO function. "
                                f"All {len(fields)} ELF fields predicted with six functions and FDEs withheld. "
                                "Private placement assumptions and dissenting controls are in the packet.")
        proposals.append(w)
        delta = [j for j, (x, y) in enumerate(zip(prior, target)) if x != y]
        rows.append(dict(id=w["id"], start=a, end=a+n, fde=hex(t.fdes[a]["fde"]), unwind_differences=diff,
                         section=sec, source_sha256=sha(raw), target_sha256=sha(target), offset=len(placed),
                         prior_sha256=sha(prior), prior_differences=delta, prior_equal=n-len(delta),
                         prior_open=len(previous), raw_equal_bytes=n, fields=resolutions, controls=tests))
        placed.extend(bodies[a])
        print(hex(a), "prior", n-len(delta), "open", len(previous), "new", n, "rejected",
              tests["competing_count"], sha(bodies[a]))
    totals = dict(bytes=len(placed), prior_raw=sum(r["prior_equal"] for r in rows),
                  prior_open=sum(r["prior_open"] for r in rows), fields=sum(len(r["fields"]) for r in rows),
                  competing=sum(r["controls"]["competing_count"] for r in rows),
                  swaps=sum(len(r["controls"]["swap_roles"]) for r in rows))
    require(tuple(totals.values())[:4] == (2350, 2149, 59, 89), "totals")
    report = dict(target_sha256=SHA, compiler_sha256=unit.sha, placed_sha256=sha(placed),
                  totals=totals, records=rows, proof=t.proof)
    print("six matching unwind records", totals)
    return bytes(placed), encoded(report), encoded(dict(windows=proposals))


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--export", type=Path, help="directory for independently generated predictions")
    parser.add_argument("--proposals", type=Path, help="optional file with six prior-preserving replacements")
    args = parser.parse_args()
    print("static Linux x86-64 #115", SHA)
    t, _, plan, bodies = predict(0xcc)
    first = encoded(t.proof)
    del t
    t, unit, again, second = predict(0x90)
    require((plan, bodies, first) == (again, second, encoded(t.proof)), "fill-sensitive inference")
    placed, records, choices = verify(t, unit, again, second)
    if args.export:
        args.export.mkdir(parents=True, exist_ok=True)
    for name, blob in (("placed.bin", placed), ("records.json", records)):
        if args.export:
            (args.export / name).write_bytes(blob)
        else:
            require((HERE / name).read_bytes() == blob, "replay drift " + name)
        print(name, sha(blob))
    if args.proposals:
        args.proposals.write_bytes(choices)
    print("2350/2350 bytes, no masks. Rejected 2350 byte mutations, 89 field changes and 6 shifts and cuts.")


if __name__ == "__main__":
    main()
