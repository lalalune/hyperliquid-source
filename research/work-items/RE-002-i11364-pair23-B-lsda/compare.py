"""Check three LSDA build conditions and three ambiguous drop callers in Linux node #115."""
import csv
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

sys.path.insert(0, str(Path.cwd() / "tools"))
import unwind_compare_115 as u

A, B, TWIN, ARC = 0x5a4e770, 0x5a4c620, 0x2c9b1b0, 0x5a8e7c0
MAP = 0x1542210
SLOT, FREE = 0x64e4cb8, 0x64df4a0
SYMBOLS = {A: b"..Box376OrArc$GT$17h", B: b"..EnumBoxArcVec$GT$17h", ARC: b"9drop_slow17h"}
BOUNDARY = {A: 34, B: 97, TWIN: 34}
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def fields(record):
    return {k: record[k] for k in (*u.FIELDS, "sites", "filters")}


def target_record(image, va):
    record = image.frame(va)
    out = dict(start=hex(va), code=image.body(va, record["range"]),
               cie=hex(record["cie_va"]), fde=hex(record["fde"]),
               raw_cie=image._record_bytes(record["cie_va"]),
               raw_fde=image._record_bytes(record["fde"]), normalized=fields(record))
    if record["lsda_va"] is not None:
        pos = image._offset(".gcc_except_table", record["lsda_va"])
        out.update(lsda=hex(record["lsda_va"]),
                   raw_lsda=image.data[pos:pos + len(record["lsda"])])
        slot = image.cies[record["cie_va"]]["personality_slot"]
        check(slot == 0x64efa28 and record["personality"] == "rust_eh_personality",
              "wrong personality or slot")
        check(record["types"] == () and out["raw_lsda"] == record["lsda"], "type entries")
    return out


def compiled(obj, anchor):
    hits = [(name, sec, off, size) for names, sec, off, size in obj.functions()
            for name in names if anchor in name.encode()
            and ("drop_in_place" in name or "9drop_slow17h" in name)]
    check(len(hits) == 1, f"ambiguous binding {hits}")
    name, sec, off, size = hits[0]
    record = obj.frame(sec, off)
    check(record and record["range"] == size, "incomplete FDE")
    body, masks = obj.body(sec, off, size)
    idx, pos, end, (cie, _), cie_at = obj._sites[sec, off]
    frame = obj.section(idx)
    rels = []
    for at, (kind, sym, add) in sorted(obj.relocations(sec).items()):
        if off <= at < off + size:
            check(kind in (2, 4, 9) and add == -4 and at + 4 <= off + size, "operand")
            rels.append(dict(offset=at-off, kind=kind, symbol=obj.symbol(sym), addend=add))
    check(tuple((r["offset"], 4) for r in rels) == masks, "non-four-byte relocation")
    data = dict(symbol=name, code=body, raw_cie=cie, raw_fde=frame[pos:end],
                cie_offset=cie_at, fde_offset=pos, end_of_frame_section=end == len(frame),
                normalized=fields(record), relocations=rels)
    if record["lsda"] is not None:
        table, start = obj.place(obj.relocations(idx)[pos + 17])
        raw = obj.section(table)[start:start + len(record["lsda"])]
        check(raw == record["lsda"] and record["types"] == () and
              not obj.relocations(table), "unexpected LSDA fixups")
        data.update(raw_lsda=raw)
    return data


def compare(build, original, image):
    body, target = build["code"], original["code"]
    fields4 = [(r["offset"], 4) for r in build["relocations"]]
    check(u.same_code(body, fields4, target), "code differs outside relocations")
    bad = bytes([body[0] ^ 1]) + body[1:]
    check(not u.same_code(bad, fields4, target), "instruction corruption accepted")
    va = int(original["start"], 16)
    refs = []
    for r in build["relocations"]:
        at = r["offset"]
        dest = va + at + 4 + struct.unpack_from("<i", target, at)[0]
        row = dict(offset=at, destination=hex(dest))
        if r["kind"] == 9:
            row["resolved"] = image.slots[dest]
        if at == BOUNDARY.get(va):
            check(r["kind"] == 9 and "9drop_slow17h" in r["symbol"] and
                  body[at-2:at] == b"\xff\x25" and dest == SLOT and
                  image.slots[dest] == hex(ARC), "wrong Arc tail call")
        elif r["symbol"] == "_rjem_sdallocx":
            check(r["kind"] == 9 and dest == FREE and image.slots[dest] == "0x635de30",
                  "wrong allocator target")
        elif r["symbol"] == "_Unwind_Resume":
            check(r["kind"] == 4 and dest == 0x63f0a50, "wrong unwind target")
        refs.append(row)
    if va in BOUNDARY:
        check(sum(row["offset"] == BOUNDARY[va] for row in refs) == 1, "missing tail call")
    left, right = build["normalized"], original["normalized"]
    return dict(status=u.cause(left, right), differences=u.differences(left, right),
                raw_equal=sum(x == y for x, y in zip(body, target)),
                extent=len(target), unmasked=len(body) - 4 * len(fields4), references=refs)


def baseline(root, wave, key):
    deps = root / f"w{wave}/x86_64-unknown-linux-gnu/release/deps"
    crate = f"node_runtime_wave{wave}_harness"
    objs = [u.Object(p.read_bytes()) for p in deps.glob(f"{crate}-*.{crate}.*.rcgu.o")
            if SYMBOLS[key] in p.read_bytes()]
    hits = [obj for obj in objs if any(SYMBOLS[key] in n.encode()
                                      for names, *_ in obj.functions() for n in names)]
    check(len(hits) == 1, f"expected one wave {wave} object")
    return compiled(hits[0], SYMBOLS[key])


def aliases(image):
    """Join the other three residual callers by full extent and test their distinct tail targets."""
    work = Path("research/work-items")
    source = work / "RE-002-node115-deps-wave-codec"
    census = json.loads((source / "census.json").read_text(encoding="utf-8"))
    bodies = (source / "bodies.bin").read_bytes()
    check(census["target_sha256"] == SHA and
          hashlib.sha256(bodies).hexdigest() == census["bodies_sha256"], "codec identity")
    pairs = {0x3f1b650: 0x3f3b450, 0x3f219a0: 0x3f404c0, 0x3f25bd0: 0x3f429c0}
    path = work / "RE-002-i11364-build-variants/results.tsv"
    with path.open() as f:
        rows = [r for r in csv.DictReader(f, delimiter="\t") if int(r["start"], 16) in pairs]
    results = {}
    for va, callee in pairs.items():
        variant, = [r for r in rows if int(r["start"], 16) == va]
        check(variant["result"] == "equal" and "Annotation" in variant["symbol"] and
              variant["seen"] == "2", "ledger changed")
        entry, = [r for r in census["records"] if r["start"] == va]
        check(entry["end"] == va + 123 and "VecDeque" in entry["symbol"], "codec binding")
        source_at = entry["source_offset"]
        body = bodies[source_at:source_at+123]
        target = target_record(image, va)
        check(hashlib.sha256(body).hexdigest() == entry["source_body_sha256"] and
              hashlib.sha256(target["code"]).hexdigest() == entry["target_body_sha256"],
              "codec digest")
        masks = [(r["offset"], r["width"]) for r in entry["relocations"]]
        check(masks == [(at, 4) for at in (46, 60, 69, 92, 111, 119)] and
              u.same_code(body, masks, target["code"]), "codec body")
        refs = [va + at + 4 + struct.unpack_from("<i", target["code"], at)[0]
                for at, _ in masks]
        check(refs == [FREE, callee, 0x3f38b20, FREE, FREE, 0x63f0a50] and
              target["code"][59] == 0xe9, "distinct tail destination")
        results[hex(va)] = dict(target=target, references=list(map(hex, refs)),
                                callee=target_record(image, callee), ledger=variant,
                                codec=entry["symbol"], unlinked_body=body, masks=masks)
    check(len({r["unlinked_body"] for r in results.values()}) == 1 and
          len({r["target"]["raw_lsda"] for r in results.values()}) == 1 and
          len({len(r["callee"]["code"]) for r in results.values()}) == 3, "alias control")
    return results


def evidence(root):
    check(u.SHA256 == SHA, "target changed")
    image = u.load_target()
    targets = {va: target_record(image, va) for va in (A, B, TWIN, ARC, MAP)}
    out = dict(target_sha256=SHA, targets={hex(v): r for v, r in targets.items()},
               variants={}, inputs={}, aliases=aliases(image))
    for wave, key in ((6, A), (7, B)):
        src = Path(f"research/work-items/RE-012-i3927-node-runtime-first-party-logic-wave{wave}/harness")
        for path in sorted(src.rglob("*")):
            if path.name in ("Cargo.lock", "Cargo.toml") or path.suffix == ".rs":
                out["inputs"][str(path)] = hashlib.sha256(path.read_bytes()).hexdigest()
        data = baseline(root, wave, key)
        verdict = compare(data, targets[key], image)
        check(verdict["differences"] == ["lsda"], "baseline changed")
        out[f"wave{wave}"] = dict(object=data, comparison=verdict)

    for label in ("local", "control", "last"):
        obj = u.Object((root / label / "arc.o").read_bytes())
        ir = (root / label / "arc.ll").read_text(encoding="utf-8")
        functions = {v: compiled(obj, tag) for v, tag in SYMBOLS.items()}
        name = functions[ARC]["symbol"]
        definition, = [s for s in ir.splitlines() if s.startswith("define ") and name in s]
        number = re.search(r" #(\d+) ", definition).group(1)
        attr, = [s for s in ir.splitlines() if s.startswith(f"attributes #{number} = ")]
        check(("nounwind" in attr) == (label != "control"), "unexpected LLVM attribute")
        comparisons = {}
        for v in (A, B, TWIN, ARC):
            if v == ARC and label == "control":
                check(len(functions[ARC]["code"]) != len(targets[ARC]["code"]), "control helper")
                comparisons[hex(v)] = dict(status="extent-mismatch", extent=len(functions[ARC]["code"]))
                continue
            compiled_body = functions[A if v == TWIN else v]
            result = compare(compiled_body, targets[v], image)
            expected = "equal"
            if (label == "control" and v in (A, B)) or (label != "control" and v == TWIN):
                expected = "call-site-ranges"
            if label == "last" and v == B:
                expected = "padding"
            check(result["status"] == expected, f"{label} {v:#x}: {result}")
            comparisons[hex(v)] = result
        for v in (A, B):
            check(functions[v]["code"] == out["wave6" if v == A else "wave7"]["object"]["code"],
                  "Rust caller is not byte-identical to original object")
            check(any(r["symbol"] == name for r in functions[v]["relocations"]), "helper binding")
        out["variants"][label] = dict(functions={hex(v): f for v, f in functions.items()},
                                       definition=definition, attributes=attr, comparisons=comparisons)

    local, last, control = (out["variants"][k]["functions"] for k in ("local", "last", "control"))
    for v, wave in ((A, 6), (B, 7)):
        old = out[f"wave{wave}"]["object"]
        check(old["raw_lsda"] == control[hex(v)]["raw_lsda"], "control LSDA")
        check(local[hex(v)]["relocations"] == control[hex(v)]["relocations"], "relocations")
        check(len(old["raw_lsda"]) == len(local[hex(v)]["raw_lsda"]) + 4, "extra row")
    p, q = local[hex(B)], last[hex(B)]
    check(not p["end_of_frame_section"] and q["end_of_frame_section"] and
          p["normalized"]["cfa"] + bytes(4) == q["normalized"]["cfa"], "padding evidence")
    for label in ("map", "infallible"):
        obj = u.Object((root / label / "tree.o").read_bytes())
        data = compiled(obj, b"..BTreeMap$LT$alloc..string..String$C$tree..Payload")
        if label == "map":
            verdict = compare(data, targets[MAP], image)
            check(verdict["status"] == "equal", "BTreeMap record")
            check([int(x["destination"], 16) for x in verdict["references"]] ==
                  [0x153cd20, FREE, 0x1538720, 0x153cd20, 0x1537e70, 0x63f0a50, 0x64df4c0],
                  "BTreeMap destinations")
            check(data["normalized"]["sites"][1] == (209, 5, 248, 0), "payload invoke")
        else:
            check(len(data["code"]) == 250 and data["normalized"]["lsda"] is None,
                  "unexpected infallible control")
            verdict = dict(status="extent-mismatch", extent=len(data["code"]))
        out["variants"][label] = dict(function=data, comparison=verdict)
    prior_path = Path("research/work-items/RE-002-i11364-callsite-windows/records.json")
    prior = json.loads(prior_path.read_text(encoding="utf-8"))
    check(prior["target"]["sha256"] == SHA, "wrong historical target")
    for va, wave in ((A, 6), (B, 7), (MAP, None)):
        old, = [w for w in prior["windows"] if int(w["start"], 16) == va]
        historical = bytes.fromhex(old["compiled_lsda"])
        check(historical != targets[va]["raw_lsda"], "no earlier discrepancy")
        if wave:
            check(historical == out[f"wave{wave}"]["object"]["raw_lsda"], "prior baseline")
        else:
            decoded = u.parse_lsda(historical, 0, len(historical), lambda *_: None)
            check(decoded["sites"][1] == (187, 27, 248, 0), "historical try range")
            out["prior_map"] = decoded
    return out


if __name__ == "__main__":
    print(json.dumps(evidence(Path(sys.argv[1])), indent=2, default=bytes.hex))
