"""Build-derived placements first, target comparisons second. Use --record only to refresh this packet."""
import argparse
import copy
import inspect
import json
from pathlib import Path
import struct

from witness import Body, Blind, COPY, EXTENTS, GATE, NODE, REMOVE, SHA, check, objset, one, refs, sha, verify
from predict import apply, models, predict
from byte_progress import compare, compare_data

HERE = Path(__file__).resolve().parent
KEYS = ("range", "cfa", "cie", "personality", "lsda", "types", "sites", "filters")
IDS = ("node115-fp-storage-retries-15612a0", "node115-fp-storage-retries-1561530",
       "node115-storage-name-gated-cleanup-gate-1563fc0")


def strict(a, b):
    check(a == b, "unequal bytes")


def reject(fn, reason):
    try:
        fn()
    except ValueError:
        return
    raise ValueError("accepted " + reason)


def mutate(data):
    for i in range(len(data)):
        bad = bytearray(data)
        bad[i] ^= 1
        reject(lambda: strict(bad, data), "one-bit mutation")
    reject(lambda: strict(data[:-1], data), "truncation")
    reject(lambda: strict(data + b"\0", data), "extension")


def load(pointer):
    data = json.loads(Path(pointer["path"]).read_bytes())
    for k in pointer["pointer"]:
        data = data[k]
    return data


def history(old, pc, plan, code):
    n, raw, fields = EXTENTS[pc], plan["raw"], plan["fields"]
    source = old["source"]
    offset = source["offset"]
    data = Path(source["path"]).read_bytes()[offset:offset+n]
    check((old["start"], old["end"], old["component"], old["target"], old.get("dependency")) ==
          (pc, pc+n, "foundation", "node115", None) and old["target_body_sha256"] == sha(code)
          and source["length"] == n and source["body_sha256"] == sha(data), "previous extent or owner")
    pending = load(old["relocations"])
    mask = {f["offset"] for f in pending}
    positions = {f["offset"] for f in fields}
    check(mask <= positions and len(mask) == len(pending), "historical masks")
    if pc == GATE:
        # Prior source was already linked. Its section addends include layout-dependent offsets.
        check(mask == positions and apply(data, dict.fromkeys(mask, 0)) == raw, "previous linked gate")
    else:
        before = old["prior_candidate"]
        origin = before["source"]
        blob = bytes.fromhex(Path(origin["path"]).read_text())
        a = origin["offset"]
        check(blob[a:a+n] == raw and sha(raw) == origin["body_sha256"] and
              [(r["offset"], r["kind"], r["addend"]) for r in load(before["relocations"])] ==
              [(r["offset"], r["kind"], r["addend"]) for r in fields], "original exercise")
        known = {f["offset"]: f["displacement"] for f in fields if f["offset"] not in mask}
        check(apply(raw, known) == data, "Wave 4 was not preserved")
    prior = compare(data, code, pending)
    initial = compare(raw, code, fields)
    result = compare(plan["body"], code, [])
    check(prior["relocation_qualified"] and initial["relocation_qualified"] and result["raw_equal"],
          "raw versus masked comparison")
    return dict(object=initial, previous=prior, placed=result, previous_masks=sorted(mask))


def control_profiles(root, main):
    # All controls change Rust retention or crate boundaries before compiling, without any node input.
    def get(profile):
        b, _ = objset(root / profile)
        return b

    def only(b, tag):
        return Body(b, one((name for name in b.names if tag in name), tag))

    no_glue = get("inline-drop")
    alt = models(no_glue)
    check(all(alt[p].raw == m.raw for p, m in main.items()), "drop control changed a subject")
    before, after = alt[GATE].child(0xac), main[GATE].child(0xac)
    check((len(before.raw), len(after.raw)) == (221, 291), "missing IO destructor control")
    print("PASS dropped IO-error destructor address in fu yields 221 B is_dir vs 291 B, same three callers")
    direct = get("direct")
    lengths = sorted(v[3] for k, v in direct.names.items() if "5store11sleep_retry" in k)
    gate = only(direct, "5store7cleanup")
    reject(lambda: models(direct), "specialized removal")
    check(lengths == [654, 1048] and len(gate.raw) == 328, "direct profile lengths")
    print("PASS specializing both removal uses gives 1048 B retry and 328 B gate")
    local = get("same-location")
    alias = only(local, "5store7cleanup")
    check(alias.raw == main[GATE].raw and alias.name(0x78) == alias.name(0x11b), "shared panic-location control")
    reject(lambda: models(local), "one location cannot name both constants")
    print("PASS local config getter retains the 342 B gate but aliases two distinct panic Locations")
    return {"inline-drop": {"symbol": before.sym, "size": len(before.raw), "object": before.raw.hex(),
                            "primary": after.raw.hex()},
            "direct": {"sizes": lengths, "gate": gate.raw.hex(), "retry": [
                Body(direct, name).raw.hex() for name in direct.names if "5store11sleep_retry" in name]},
            "same-location": {"object": alias.raw.hex(), "location": alias.name(0x78),
                              "primary": [main[GATE].name(x) for x in (0x78, 0x11b)]}}


def hidden_run(raw, build, bodies):
    check(sha(raw) == SHA, "target digest")
    print("Linux x86-64 node #115", SHA)
    lengths = {pc: len(b.metadata()[1]) for pc, b in bodies.items()}
    previous = None
    for fill in (0, 0xa5):
        v = Blind(raw, fill, lengths)
        for sec, a, n in v.hidden:
            off = v._offset(sec, a)
            strict(v.data[off:off+n], bytes([fill])*n)
            reject(lambda: v.read(sec, a, 1), "hidden prefix")
            reject(lambda: v.read(sec, a+n-1, 1), "hidden suffix")
        result = predict(v, build)
        if previous is not None:
            check(previous == result, "poisoned projection changed prediction")
        previous = result
        del v
    print("PASS 00 and a5 fills, all three text spans including padding, index rows, FDEs and LSDAs withheld")
    return previous


def references(root, target, plans):
    rows = refs.windows(root / "primary", target, EXTENTS, None)
    check(len(rows) == 3 and {int(r["start"], 16) for r in rows} == set(EXTENTS), "one full body per subject")
    for r in rows:
        pc = int(r["start"], 16)
        r["harness"] = "retries34"
        verify.check(target, r)
        unresolved = [f["offset"] for f in r["fields"] if f["class"] not in refs.SAME]
        check(unresolved == ([0x12, 0xe5, 0xf7, 0x10d] if pc == GATE else []) and
              all(f["class"] in refs.SAME+("cell",) for f in r["fields"]), "unexplained callee")
        # refs.windows only fills content-matched references. Resolve cells by the outside witness proof.
        left = bytes.fromhex(r["body"])
        fills = {f["offset"]: f["displacement"] for f in plans[pc]["fields"] if f["offset"] in unresolved}
        strict(apply(left, fills), plans[pc]["body"])
        for i in range(len(r["fields"])):
            changed = copy.deepcopy(r)
            changed["fields"][i]["to"] = "0x0"
            reject(lambda: verify.check(target, changed), "wrong reference")
    print(verify.summary(rows))
    return sorted(rows, key=lambda r: int(r["start"], 16))


def compare_all(target, plans, evidence, bodies):
    old = json.loads((HERE / "previous.json").read_bytes())
    check(tuple(w["id"] for w in old) == IDS, "prior IDs")
    placed, gates, rows, seen = bytearray(), bytearray(), [], set()
    flips = alt_count = reloc_count = 0
    widths = {COPY: (68, 65, 10), REMOVE: (92, 89, 14), GATE: (16, 15, 2)}
    for prev in old:
        pc = prev["start"]
        n, plan, body = EXTENTS[pc], plans[pc], bodies[pc]
        code = target.elf.body(pc, n)
        check(target.elf.fdes[pc]["end"] == pc+n, "target extent")
        strict(plan["body"], code)
        base = history(prev, pc, plan, code)
        for step in (-1, 1):
            reject(lambda: strict(plan["body"], target.elf.body(pc+step, n)), "shifted function")
        mutate(code)
        flips += n
        fills = {f["offset"]: f["displacement"] for f in plan["fields"]}
        strict(apply(plan["body"], dict.fromkeys(fills, 0)), plan["raw"])
        for f in plan["fields"]:
            o, dest = f["offset"], f["selected"]
            check(pc+o+4+struct.unpack_from("<i", code, o)[0] == dest, "destination")
            reloc_count += 1
            reject(lambda: strict(apply(plan["body"], {o: 0}), code), "omitted field")
            reject(lambda: strict(apply(plan["body"], {o: fills[o]+1}), code), "shifted binding")
            for a in evidence["choices"][f["role"]]:
                if a != dest:
                    reject(lambda: strict(apply(plan["body"], {o: a-pc-o-4}), code), "wrong alternative")
                    alt_count += 1
        # Check both the linked records and a separately decoded logical LSDA without its alignment bytes.
        cf = body.obj.frame(body.sec, 0)
        theirs = target.elf.frame(pc)
        check(all(cf[key] == theirs[key] for key in KEYS), "unwind program or LSDA differs")
        lsda = plan["metadata"]["lsda"][1]
        logical = len(cf["lsda"])
        check((len(lsda), logical, len(cf["sites"])) == widths[pc] and lsda[:logical] == cf["lsda"]
              and not any(lsda[logical:]), "aligned exception table")
        check([theirs[k] for k in ("cie_va", "fde", "lsda_va")] ==
              [plan["metadata"][k][0] for k in ("cie", "fde", "lsda")], "metadata addresses")
        uw = {}
        for key, (addr, raw) in plan["metadata"].items():
            strict(raw, target.read(addr, len(raw)))
            if addr not in seen:
                mutate(raw)
                flips += len(raw)
                seen.add(addr)
            uw[key] = dict(address=addr, length=len(raw), sha256=sha(raw), bytes_hex=raw.hex())
        if pc == GATE:
            for key in ("index", "fde", "lsda"):
                addr, raw = plan["metadata"][key]
                if key == "lsda":
                    raw = raw[:logical]
                check(compare_data(raw, target.read(addr, len(raw)), [], {}, addr)["raw_equal"], "gate metadata")
                uw[key]["data_source_offset"] = len(gates)
                uw[key]["data_size"] = len(raw)
                gates.extend(raw)
        stats = base["object"], base["previous"]
        print(f"{pc:#x} Rust {stats[0]['raw_equal_bytes']}/{n} prior {stats[1]['raw_equal_bytes']}/{n} "
              f"placed {n}/{n}, {len(plan['fields'])} fields, FDE {uw['fde']['length']}, LSDA "
              f"{logical}/{len(lsda)} B and {len(plan['sites'])} sites")
        rows.append(dict(start=pc, end=pc+n, source_offset=len(placed), symbol=body.sym,
                         target_body_sha256=sha(code), source_body_sha256=sha(plan["body"]),
                         fields=plan["fields"], compiled_code=body.raw.hex(), comparisons=base,
                         metadata=uw, compiled_metadata=[x.hex() for x in body.metadata()],
                         lsda_logical_length=logical, sites=plan["sites"]))
        placed.extend(plan["body"])
    check(len(placed) == 2076 and len(gates) == 79 and reloc_count == 67 and flips == 2532, "totals")
    print(f"PASS {flips} one-bit mutations, {reloc_count} omitted and shifted fields, "
          f"{alt_count} alternate bindings, 6 boundary shifts and strict record lengths")
    return rows, bytes(placed), bytes(gates), dict(flips=flips, fields=reloc_count, alternatives=alt_count)


def encode(content):
    return (json.dumps(content, indent=2)+"\n").encode()


def run(root):
    build, _ = objset(root / "primary")
    bodies = models(build)
    controls = control_profiles(root, bodies)
    plans, evidence = hidden_run(NODE.read_bytes(), build, bodies)
    # The live ELF becomes available for comparisons only once predictions are frozen.
    target = refs.Target()
    rows, placed, gate, controls["negative_counts"] = compare_all(target, plans, evidence, bodies)
    refs_rows = references(root, target, plans)
    doc = dict(target_sha256=SHA, records=rows, evidence=evidence,
               verifier_check_sha256=sha(inspect.getsource(verify.check).encode()))
    return {"comparison.json": encode(doc), "records.json": encode(refs_rows), "controls.json": encode(controls),
            "placed.bin": placed, "gate-unwind.bin": gate}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--record", action="store_true")
    parser.add_argument("root", type=Path)
    args = parser.parse_args()
    for name, data in run(args.root).items():
        if args.record:
            (HERE / name).write_bytes(data)
        strict((HERE / name).read_bytes(), data)
        print(sha(data), name)


if __name__ == "__main__":
    main()

