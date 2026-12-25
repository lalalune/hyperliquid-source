"""Verify the nine-window holdout, then test alternative assignments separately."""
import argparse
from bisect import bisect
from itertools import combinations
import json
import struct

from place import (HERE, WORK, EXCLUDE, LANES, SCOPE, SHA, Outside, Target, compare,
                   operands, predict, require, only, sha)


def bytes_json(data):
    return (json.dumps(data, indent=1) + "\n").encode()


def changed(blob, n):
    return blob[:n] + bytes([blob[n] ^ 1]) + blob[n+1:]


def seal(img, results, variants):
    """Commit to both complete buffers and all six alternatives before any observations."""
    require(set(results) == set(SCOPE) and set(img.unwind) == set(SCOPE), "extent set")
    code = b"".join(results[va]["body"] for va in SCOPE)
    frames = b"".join(img.unwind[va] for va in SCOPE)
    choices = [{"order": list(order), "sha256": sha(b"".join(v[a] for a in SCOPE[:3]))}
               for order, v in variants.items()]
    seal = dict(placed_sha256=sha(code), unwind_sha256=sha(frames), alternatives=choices)
    print("frozen code", len(code), sha(code))
    print("frozen FDEs", len(frames), sha(frames))
    print("six dispatcher layouts", sha(bytes_json(choices)))
    return code, frames, seal


def read_sites(img, sites, allowed):
    """Open just the four bytes of each indicated call operand in the authenticated file."""
    values = {}
    section = img.section(SCOPE[0])
    with (HERE.parents[2] / "artifacts/node/115/hl-node").open("rb") as f:
        for site in sites:
            require(any(va < site and site + 4 <= img.upper[va] for va in allowed), "observation scope")
            f.seek(section["offset"] + site - section["address"])
            raw = f.read(4)
            values[site] = site + 4 + struct.unpack("<i", raw)[0]
    return values


def through_scans(img, compiler, variants):
    """Separate conditional experiment. Only raw callers, no previous layout predictions."""
    source = (WORK / "RE-009-i3910-checkpoint-placement/object.json").read_bytes()
    functions = json.loads(source)["functions"]
    calls = {}
    entries = sorted(img.fdes)
    chains = {}
    for lane, pc in (("slot", 0x3c282bf), ("account", 0x3c27fdf), ("contract", 0x3c2859f)):
        caller = entries[bisect(entries, pc)-1]
        inst, scan = img.edges(caller)[pc+1-caller]
        require(inst.address == pc and inst.bytes[0] == 0xe8 and
                img.read(pc-11, 5) == b"\xba" + struct.pack("<I", 1_000_000), "batch constructor")
        row, fold, driver = (functions[lane+k] for k in ("", "_fold", "_extend"))
        require(scan in EXCLUDE[1:4] and len(bytes.fromhex(row["raw"])) <= img.upper[scan]-scan <
                len(bytes.fromhex(row["raw"]))+16, "scanner shape")
        extend = compiler["rows"][lane]["extend"]
        require(driver["raw"] == extend["raw"] and
                [(off, kind, add) for off, _, kind, add in driver["fields"]] ==
                [(f["offset"], f["kind"], f["addend"]) for f in extend["fields"]],
                "separate dispatcher object")
        sites = [scan+off for off, name, kind, add in row["fields"] if
                 name.removeprefix(".text.") == fold["symbol"] and (kind, add) == (4, -4)]
        require(len(sites) == 2, "full and tail scanner calls")
        observed = read_sites(img, sites, [scan])
        f = only(set(observed.values()))
        require(f in EXCLUDE[4:], "fold target")
        off = only(o for o, name, kind, add in fold["fields"] if
                   name == driver["symbol"] and (kind, add) == (4, -4))
        dispatch = read_sites(img, [f+off], [f])
        v = dispatch[f+off]
        require(v in SCOPE[:3], "dispatcher target")
        calls.update(observed | dispatch)
        chains[lane] = dict(caller_site=pc, scan=scan, scan_fields=sites, fold=f, fold_field=f+off, extend=v)
    reverse = {r["extend"]: lane for lane, r in chains.items()}
    order = tuple(reverse[a] for a in SCOPE[:3])
    require(len(calls) == 9 and order in variants, "disjoint scanner inputs")
    print("conditional raw scanner/fold observations", len(calls), "order", order)
    return dict(object_sha256=sha(source), inputs=chains, order=order), functions


def two_sites(img, results, variants):
    """Use the first two dispatchers by address, independent of scanner and fold observations."""
    sites = [va + only(results[va]["relocations"])["offset"] for va in SCOPE[:2]]
    observed = read_sites(img, sites, SCOPE[:2])
    def compatible(order):
        return all(site + 4 + struct.unpack_from("<i", variants[order][va], site-va)[0] == observed[site]
                   for va, site in zip(SCOPE, sites))
    order = only(o for o in variants if compatible(o))
    print("conditional two-site observations", list(map(hex, sites)), "order", order)
    return dict(order=order, readback={hex(k): v for k, v in observed.items()}, held_out=SCOPE[2])


def check_scans(target, conditional, functions):
    for lane, chain in conditional["inputs"].items():
        for key, suffix in (("scan", ""), ("fold", "_fold")):
            row = functions[lane+suffix]
            raw, dest = bytes.fromhex(row["raw"]), target.body(chain[key])
            fields = [dict(offset=o, kind=k, width=4, addend=a) for o, _, k, a in row["fields"]]
            require(compare(raw, dest, fields)["relocation_qualified"], "scanner/fold object")
            sites = chain["scan_fields"] if key == "scan" else [chain["fold_field"]]
            expected = chain["fold" if key == "scan" else "extend"]
            for pc in sites:
                off = pc-chain[key]
                require(dest[off-1] == 0xe8 and pc+4 + struct.unpack_from("<i", dest, off)[0] == expected,
                        "caller readback")


def predecessor(target):
    prior = {}
    for name in ("rayon", "consumers"):
        path = WORK / ("RE-009-i3910-checkpoint-" + name)
        doc = json.loads((path / "census.json").read_bytes())
        raw = (path / "bodies.bin").read_bytes()
        require(doc["target_sha256"] == SHA, "prior target digest")
        for r in doc["records"]:
            va = r["start"]
            data = raw[r["source_offset"]:r["source_offset"] + r["end"] - va]
            require(sha(data) == r["source_body_sha256"] and
                    sha(target.body(va)) == r["target_sha256"], "prior digest")
            prior[va] = (r, data)
    require(set(prior) == set(SCOPE), "predecessor set")
    return prior


def check_variants(target, results, variants, order):
    group = SCOPE[:3]
    off = only({only(results[x]["relocations"])["offset"] for x in group})
    require(off == 0xac, "residual displacement")
    differences, assignments = [], []
    seen = {a: target.body(a) for a in group}
    for v, bodies in variants.items():
        distance = sum(x != y for a in group for x, y in zip(bodies[a], seen[a]))
        require((distance == 0) == (v == order), "dispatcher order")
        differences.append(dict(order=v, unequal_bytes=distance))
    for n in range(4):
        for subset in combinations(group, n):
            choices = [v for v, layouts in variants.items() if
                       all(layouts[a][off:off+4] == seen[a][off:off+4] for a in subset)]
            require(len(choices) == (6, 2, 1, 1)[n] and order in choices, "assignment cardinality")
            assignments.append(dict(sites=[a+off for a in subset], remaining=len(choices)))
    immutable = sum(len(set(col)) == 1 for a in group for col in zip(*(v[a] for v in variants.values())))
    print("conditional mismatches", [r["unequal_bytes"] for r in differences],
          "viable assignments", [r["remaining"] for r in assignments], "invariant dispatcher bytes", immutable)
    return dict(observed_distances=differences, assignments=assignments, invariant_dispatcher_bytes=immutable)


def alternatives(target, img, results, compiler):
    """A plausible alternate destination must still fail the narrower, placed comparison."""
    tested = {}
    for role in ("worker", "consume", "encoder", "reserve"):
        candidates = {r["destination"] for result in results.values() for r in result["fields"] if r["role"] == role}
        if role == "reserve":
            candidates = set(img.evidence[role]["matches"])
        count = 0
        for a, result in results.items():
            for r in result["fields"]:
                if r["role"] != role:
                    continue
                k = result["lane"] or LANES[0]
                row = compiler["rows"][k][result["role"]]
                body, off = target.body(a), r["offset"]
                for v in candidates - {r["destination"]}:
                    bad = bytearray(result["body"])
                    struct.pack_into("<i", bad, off, v-a-off-4)
                    require(compare(bytes.fromhex(row["raw"]), bad, row["fields"])["relocation_qualified"]
                            and not compare(bad, body, result["relocations"])["relocation_qualified"],
                            "alternate " + role)
                    count += 1
        require(count == (204 if role == "reserve" else 6), "alternative count")
        tested[role] = count
    locations = 0
    for item in img.evidence["constants"].values():
        if "path" in item:
            data = item["path"].encode()
            require(target.read(item["path_address"]+1, len(data)) != data, "shifted source path")
            locations += 1
    require(locations == 2, "Rust Location controls")
    tested["location"] = locations
    swapped = 0
    for group in (SCOPE[:3], SCOPE[3:6], SCOPE[6:]):
        for a in group:
            expected = img.unwind[a]
            ptr = img.address[a]
            for peer in group:
                if a == peer:
                    continue
                pos = img.evidence["metadata"][hex(peer)]["lsda"]
                wrong = bytearray(expected)
                struct.pack_into("<i", wrong, 17, pos-ptr-17)
                require(bytes(wrong) != target.read(ptr, len(expected)), "alternative LSDA")
                swapped += 1
    require(swapped == 18, "LSDA controls")
    tested["lsda"] = swapped
    print("rejected alternate bindings", tested)
    return tested


def validate_row(target, va, result, compiler, prior, order):
    lane = result["lane"] or order[SCOPE.index(va)]
    role = result["role"]
    obj = compiler["rows"][lane][role]
    raw, code, actual = bytes.fromhex(obj["raw"]), result["body"], target.body(va)
    old, old_data = prior[va]
    require(raw == old_data and old["role"].split()[0] == lane, "prior lane and code")
    refs = {r["offset"]: r for r in obj["fields"]}
    require([(r["offset"], r["type"], r["addend"]) for r in old["relocations"]] ==
            [(r["offset"], r["kind"], r["addend"]) for r in obj["fields"]], "prior fields")
    before = compare(raw, actual, obj["fields"])
    after = compare(code, actual, result["relocations"])
    require(before["relocation_qualified"] and after["relocation_qualified"]
            and old["raw_equal"] == before["raw_equal_bytes"], "code mismatch")
    decoded = operands(target.disassemble(va, actual), va, va+len(actual))
    require(set(decoded) == set(refs), "compiler and target operand boundaries")
    verified = []
    for item in result["fields"]:
        off = item["offset"]
        ins, dest = decoded[off]
        require(item["destination"] == dest and item["bytes"] == actual[off:off+4].hex(), "field readback")
        verified.append(item | dict(instruction=ins.address, encoding=ins.bytes.hex()))
        require(compare(raw, changed(actual, off), obj["fields"])["relocation_qualified"] and
                not compare(code, changed(actual, off), result["relocations"])["relocation_qualified"],
                "masked displacement control")
    held = {off for r in result["relocations"] for off in range(r["offset"], r["offset"]+4)}
    for j in range(len(actual)):
        require(compare(code, changed(actual, j), result["relocations"])["relocation_qualified"] == (j in held),
                "single-byte control")
    print(hex(va), role, lane, "raw", before["raw_equal_bytes"], "placed", after["raw_equal_bytes"],
          "/", len(actual), "predictions", len(verified), "mask", len(held))
    return dict(start=va, end=va+len(code), role=role, lane_before_readback=result["lane"], observed_lane=lane,
                compiler_body_sha256=sha(raw), source_body_sha256=sha(code), target_body_sha256=sha(actual),
                raw_comparison=before, comparison=after, fields=verified, relocations=result["relocations"])


def verify_frame(target, img, va, prediction):
    description = img.evidence["metadata"][hex(va)]
    fde = target.fdes[va]
    require(all(fde[key] == description[key] for key in ("fde", "cie", "lsda")), "frame pointers")
    actual = target.read(fde["fde"], len(prediction))
    require(prediction == actual and struct.unpack_from("<I", actual)[0]+4 == len(actual), "FDE mismatch")
    lsda = bytes.fromhex(description["lsda_section"])
    require(target.read(fde["lsda"], len(lsda)) == lsda, "LSDA mismatch")
    for i in range(len(actual)):
        require(changed(actual, i) != prediction, "FDE control")
    return dict(address=fde["fde"], bytes=len(actual), source_sha256=sha(prediction), target_sha256=sha(actual),
                lsda=fde["lsda"], lsda_bytes=len(lsda), lsda_sha256=sha(lsda))


def main(record):
    compiler_bytes = (HERE / "compiler.json").read_bytes()
    compiler = json.loads(compiler_bytes)
    print("Linux x86-64 node #115", SHA)
    img = Outside()
    results, variants = predict(img, compiler)
    code, frames, frozen = seal(img, results, variants)
    # Neither conditional experiment may change those predictions.
    scan, functions = through_scans(img, compiler, variants)
    pair = two_sites(img, results, variants)
    require(pair["order"] == scan["order"], "conditional assignments disagree")
    target = Target()
    check_scans(target, scan, functions)
    prior = predecessor(target)
    controls = check_variants(target, results, variants, scan["order"])
    controls["rejected_alternatives"] = alternatives(target, img, results, compiler)
    rows = []
    pos = frame_pos = 0
    for va in SCOPE:
        item = validate_row(target, va, results[va], compiler, prior, scan["order"])
        fr = verify_frame(target, img, va, img.unwind[va])
        n, m = item["end"]-va, fr["bytes"]
        require(code[pos:pos+n] == results[va]["body"] and frames[frame_pos:frame_pos+m] == img.unwind[va],
                "frozen output changed")
        item.update(source_offset=pos, frame=fr | dict(source_offset=frame_pos))
        rows.append(item)
        pos, frame_pos = pos+n, frame_pos+m
    stats = dict(bytes=pos, raw_equal=sum(r["raw_comparison"]["raw_equal_bytes"] for r in rows),
                 placed_equal=sum(r["comparison"]["raw_equal_bytes"] for r in rows),
                 unmasked=sum(r["comparison"]["non_relocation_bytes"] for r in rows),
                 placed_fields=sum(len(r["fields"]) for r in rows), masked_fields=sum(len(r["relocations"]) for r in rows),
                 frame_bytes=frame_pos, lsda_input_bytes=sum(r["frame"]["lsda_bytes"] for r in rows))
    require(pos == len(code) == 6677 and frame_pos == len(frames) == 984 and stats["placed_fields"] == 105
            and stats["masked_fields"] == 3 and stats["unmasked"] == 6665, "denominators")
    controls.update(code_changes_rejected=stats["unmasked"], code_changes_inside_mask=pos-stats["unmasked"],
                    field_changes_rejected=stats["placed_fields"], fde_changes_rejected=len(frames))
    print("holdout totals", stats)
    print("controls", controls["code_changes_rejected"], "code changes rejected,",
          controls["code_changes_inside_mask"], "inside masks, 105 field shifts rejected, 984 FDE changes rejected")
    doc = dict(target_sha256=SHA, compiler_sha256=sha(compiler_bytes), frozen=frozen, outside=img.evidence, records=rows,
               totals=stats, conditional=dict(scanner=scan, first_two=pair), controls=controls)
    for name, data in (("placed.bin", code), ("unwind.bin", frames), ("records.json", bytes_json(doc))):
        if record:
            (HERE / name).write_bytes(data)
        require(data == (HERE / name).read_bytes(), name)
        print(name, len(data), sha(data))


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--record", action="store_true")
    main(ap.parse_args().record)
